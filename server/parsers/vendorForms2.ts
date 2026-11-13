/**
 * More records in the form the product writes them, for products whose
 * existing readers were written against a format the product does not emit:
 * Synology DSM, Microsoft NPS (IAS log format), TeamCity's audit log and Jamf
 * Protect alerts. Each returns the parser identity that already existed.
 *
 * #StumpIndustriesLLC;)
 */
import { type NormalizedLog, _isJsonDoc, _parseRfc3164Utc, safeIp, safeUser, vendorTime } from "./common";

/** `<pri>Mon dd hh:mm:ss host body` → its parts; null when the line is not that. */
function _hdr3164(line: string): { ts: Date; host: string; body: string } | null {
  const m = line.match(/^(?:<\d{1,3}>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/);
  if (!m) return null;
  return { ts: _parseRfc3164Utc(m[1]) ?? new Date(), host: m[2], body: m[3] };
}

/**
 * Synology DSM. The connection log is `Connection: User [name] from [addr]
 * <what happened> via [service] …`, and the file-service log is
 * `WinFileService Event: <op>, Path: …, File/Folder: …, Size: …, User: …, IP: …`.
 * The existing reader wanted "via [x]" directly after the address, which only
 * the transfer log has, so a failed DSM login was stored as an anonymous
 * syslog line.
 */
export function readSynologyDsmRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const h = _hdr3164(line);
  if (!h) return null;
  const conn = h.body.match(/^Connection: User \[([^\]]{1,128})\] from \[([0-9a-fA-F.:]{3,45})\] (.{1,400})$/);
  // "…from [addr] via [SMB] accessed … and deleted file […]" is the transfer
  // log, which parseSynology reads.
  if (conn && !conn[3].startsWith("via [")) {
    const what = conn[3];
    const failed = /\bfailed to (?:log|sign) in\b/i.test(what);
    const ok = !failed && /\b(?:logged|signed) in\b/i.test(what);
    const out = /\b(?:logged|signed) out\b/i.test(what);
    const via = what.match(/via \[([^\]]{1,40})\]/)?.[1];
    return {
      timestamp: h.ts, source: "synology",
      level: failed ? "warn" : "info",
      category: failed || ok || out ? "authentication" : "storage",
      message: `Synology${via ? ` ${via}` : ""}: ${conn[1]} from ${conn[2]} ${what}`.slice(0, 400),
      sourceIp: safeIp(conn[2]), user: safeUser(conn[1]), hostname: h.host,
      action: failed ? "login_failed" : ok ? "login" : out ? "logout" : undefined,
      fields: via ? { service: via } : undefined,
      rawLine: line, parserUsed: "synology",
    };
  }
  const fs = h.body.match(/^WinFileService Event: (\w+), Path: (.{1,400}?), File\/Folder: (\w+), Size: ([^,]{1,24}), User: ([^,]{1,128}), IP: ([0-9a-fA-F.:]{3,45})\s*$/);
  if (fs) {
    const op = fs[1].toLowerCase();
    return {
      timestamp: h.ts, source: "synology",
      level: op === "delete" ? "warn" : "info",
      category: "storage",
      message: `Synology SMB ${op}: ${fs[2]} (${fs[3].toLowerCase()}, ${fs[4]}) by ${fs[5]} from ${fs[6]}`.slice(0, 400),
      sourceIp: safeIp(fs[6]), user: safeUser(fs[5]), hostname: h.host,
      action: op === "delete" ? "delete" : op === "write" || op === "rename" || op === "move" ? "modify" : op === "create" || op === "mkdir" ? "create" : "access",
      fields: { filePath: fs[2].slice(0, 400), operation: op },
      rawLine: line, parserUsed: "synology",
    };
  }
  return null;
}

/**
 * Microsoft Network Policy Server, IAS log format: one comma-separated record
 * per RADIUS packet, beginning `"SERVER","IAS",MM/DD/YYYY,HH:MM:SS,<type>,`.
 * Column order is fixed by the format. Packet type 1 is the request, 2 an
 * accept, 3 a reject; the reason code says why. Times are the server's local
 * time with no zone, read as UTC like every other zoneless stamp here.
 */
export function readMicrosoftNpsIasRecord(line: string): NormalizedLog | null {
  if (!/^"[^"]{1,64}","IAS",\d\d\/\d\d\/\d{4},\d\d:\d\d:\d\d,\d{1,2},/.test(line)) return null;
  // Split by hand: a quoted field may hold a comma, and no field here needs more.
  const f: string[] = [];
  for (let i = 0, cur = "", q = false; i <= line.length && f.length <= 40; i++) {
    const ch = line[i];
    if (ch === '"') { q = !q; continue; }
    if (ch === undefined || (ch === "," && !q)) { f.push(cur); cur = ""; continue; }
    cur += ch;
  }
  const type = f[4];
  const [mo, dd, yyyy] = f[2].split("/");
  const ts = new Date(`${yyyy}-${mo}-${dd}T${f[3]}Z`);
  const reason = f[25];
  const kind = type === "1" ? "Access-Request" : type === "2" ? "Access-Accept" : type === "3" ? "Access-Reject"
    : type === "4" ? "Accounting-Request" : type === "11" ? "Access-Challenge" : `packet-type-${type}`;
  const fields: Record<string, string> = { packetType: kind };
  const put = (k: string, v: string | undefined) => { if (v) fields[k] = v.slice(0, 200); };
  put("callingStationId", f[8]); put("calledStationId", f[7]); put("nasIdentifier", f[11]);
  put("clientFriendlyName", f[16]); put("policyName", f[24]); put("reasonCode", reason);
  return {
    timestamp: isNaN(ts.getTime()) ? new Date() : ts,
    source: "microsoft-nps",
    level: type === "3" ? "warn" : "info",
    category: "authentication",
    message: `NPS ${kind} user=${f[5] || "?"}${f[16] ? ` client=${f[16]}` : ""}${f[8] ? ` station=${f[8]}` : ""}`
      + (f[24] ? ` policy=${f[24]}` : "") + (type === "3" && reason ? ` reason=${reason}` : ""),
    // The NAS (switch, controller, VPN gateway) that asked, as the server saw it.
    sourceIp: safeIp(f[15] || f[12]),
    user: safeUser(f[5]),
    hostname: f[0],
    action: type === "2" ? "login" : type === "3" ? "login_failed" : undefined,
    fields,
    rawLine: line, parserUsed: "microsoft-nps-syslog",
  };
}

/**
 * TeamCity's audit trail (teamcity-activities.log):
 *   [2024-05-16 10:00:00,123]   INFO - tbrains.buildServer.ACTIVITIES.AUDIT - user_create: User "x" was created by "user with id=12"
 * The existing reader looks for build status lines; the audit trail — who
 * created a user, changed a role, edited a build configuration — went unread.
 */
export function readTeamCityAuditRecord(line: string): NormalizedLog | null {
  const m = line.match(/^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d{3}\]\s+\w+ -\s+[\w.]*ACTIVITIES\.AUDIT - ([a-z_]{2,60}): (.{1,600})$/);
  if (!m) return null;
  const act = m[2];
  const by = m[3].match(/\bby "?(?:user with id=(\d+)|([^"\s]{1,128}))"?\s*$/);
  return {
    timestamp: vendorTime(m[1].replace(" ", "T") + "Z"),
    source: "teamcity",
    level: /^(?:user_create|user_remove|user_add_role|role_|token_create|auth_|project_remove|server_)/.test(act) ? "warn" : "info",
    category: "audit",
    message: `[TeamCity audit] ${act}: ${m[3]}`.slice(0, 600),
    user: safeUser(by?.[2]),
    action: act,
    fields: by?.[1] ? { actorId: by[1] } : undefined,
    rawLine: line, parserUsed: "teamcity",
  };
}

/**
 * Jamf Protect alert as it is forwarded to a SIEM: the event is under
 * `input`, the Mac under `input.host`, and what was seen under `input.match`
 * (the triggering event, and the analytic "facts" that matched it).
 */
export function parseJamfProtectAlert(obj: any): NormalizedLog | null {
  const inp = obj?.input;
  if (!inp || typeof inp !== "object" || typeof inp.eventType !== "string" || !inp.host || !inp.match) return null;
  const ev = inp.match.event ?? {};
  const facts: any[] = Array.isArray(inp.match.facts) ? inp.match.facts : [];
  const fact = facts[0] ?? {};
  const acts = [...(Array.isArray(inp.match.actions) ? inp.match.actions : []), ...facts.flatMap((x) => Array.isArray(x?.actions) ? x.actions : [])]
    .map((a) => String(a?.name ?? "")).filter(Boolean);
  const prevented = acts.some((a) => /prevent|block|quarantin/i.test(a));
  const sev = Number(inp.match.severity ?? fact.severity);
  const tsNum = Number(ev.timestamp);
  const fields: Record<string, string | number> = { eventType: inp.eventType.slice(0, 80) };
  if (typeof fact.human === "string") fields.threatName = fact.human.slice(0, 200);
  if (typeof ev.path === "string") fields.processPath = ev.path.slice(0, 600);
  if (Array.isArray(inp.match.tags) && inp.match.tags.length) fields.tags = inp.match.tags.slice(0, 8).join(",");
  if (typeof inp.host.serial === "string") fields.serial = inp.host.serial.slice(0, 40);
  return {
    timestamp: Number.isFinite(tsNum) && tsNum > 0 ? new Date(tsNum > 1e12 ? tsNum : tsNum * 1000) : new Date(),
    source: "jamf",
    level: sev >= 3 ? "error" : sev === 2 ? "warn" : "info",
    category: "edr",
    message: `Jamf Protect ${inp.eventType}${fact.human ? `: ${fact.human}` : ""}${ev.path ? ` path=${ev.path}` : ""}`
      + (acts.length ? ` actions=${Array.from(new Set(acts)).join(",")}` : ""),
    hostname: typeof inp.host.hostname === "string" ? inp.host.hostname : undefined,
    sourceIp: safeIp(Array.isArray(inp.host.ips) ? inp.host.ips.find((i: unknown) => typeof i === "string" && /^\d/.test(i)) : undefined),
    user: safeUser(typeof ev.user === "string" ? ev.user : undefined),
    action: prevented ? "blocked" : "detected",
    fields,
    rawLine: JSON.stringify(obj).slice(0, 2000),
    parserUsed: "jamf",
  };
}

/**
 * The detail a Windows Security event carries in its EventData, for the JSON
 * shippers (Winlogbeat, Elastic Agent, NXLog). Their readers composed
 * `[EventID 5145] Network share access check — user=… src=…` and stopped: the
 * share, the object, the privileges, the target server — the part of the event
 * a rule is written on — were in `event_data` and never reached the message or
 * a field. The text renderings of the same events already carry them.
 */
const _WIN_JSON_DETAIL: Record<string, Array<[label: string, key: string, field?: string]>> = {
  "5140": [["share", "ShareName", "share"], ["accessMask", "AccessMask"]],
  "5145": [["share", "ShareName", "share"], ["relativeTarget", "RelativeTargetName", "relativeTarget"], ["accessMask", "AccessMask"]],
  "4663": [["objectName", "ObjectName", "objectName"], ["process", "ProcessName", "processPath"], ["accessMask", "AccessMask"]],
  "4656": [["objectName", "ObjectName", "objectName"], ["process", "ProcessName", "processPath"], ["accessMask", "AccessMask"]],
  "4672": [["privileges", "PrivilegeList", "privileges"]],
  "4648": [["targetServer", "TargetServerName", "targetServer"], ["process", "ProcessName", "processPath"]],
  "4776": [["workstation", "Workstation", "workstation"], ["status", "Status", "status"]],
  "4771": [["status", "Status", "status"], ["preAuthType", "PreAuthType"]],
  "4768": [["status", "Status", "status"], ["service", "ServiceName"], ["ticketEncryption", "TicketEncryptionType", "ticketEncryption"]],
  "4769": [["status", "Status", "status"], ["service", "ServiceName", "serviceName"], ["ticketEncryption", "TicketEncryptionType", "ticketEncryption"]],
  "4698": [["task", "TaskName", "taskName"]],
  "4720": [["target", "TargetUserName", "targetUser"]],
  "4728": [["member", "MemberName", "memberName"], ["group", "TargetUserName", "group"]],
  "4732": [["member", "MemberName", "memberName"], ["group", "TargetUserName", "group"]],
  "4756": [["member", "MemberName", "memberName"], ["group", "TargetUserName", "group"]],
};
export function winJsonDetail(eid: string, ed: any): { text: string; fields: Record<string, string> } {
  const spec = _WIN_JSON_DETAIL[eid];
  const fields: Record<string, string> = {};
  if (!spec || !ed || typeof ed !== "object") return { text: "", fields };
  const parts: string[] = [];
  for (const [label, key, field] of spec) {
    const v = ed[key];
    if (typeof v !== "string" && typeof v !== "number") continue;
    const t = String(v).replace(/\s+/g, " ").trim();
    if (!t || t === "-") continue;
    parts.push(`${label}=${t.slice(0, 300)}`);
    if (field) fields[field] = t.slice(0, 400);
  }
  return { text: parts.length ? " " + parts.join(" ") : "", fields };
}

/**
 * strongSwan's charon daemon, as syslog delivers it: `charon[pid]: NN[IKE] …`.
 * The syslog reader strips the header and hands on the body, which no longer
 * contains the word the strongSwan reader looks for, so these arrived as
 * anonymous syslog. Read here with the header: the two lines that are a VPN
 * login and a failed one.
 */
export function readCharonRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const h = _hdr3164(line);
  const m = h?.body.match(/^charon(?:-systemd)?(?:\[\d+\])?:\s+\d{1,3}\[(IKE|CFG)\]\s+(.{1,500})$/);
  if (!h || !m) return null;
  const text = m[2];
  const est = text.match(/^IKE_SA (\S+)\[\d+\] established between (\d{1,3}(?:\.\d{1,3}){3})\[([^\]]{1,128})\]\.\.\.(\d{1,3}(?:\.\d{1,3}){3})\[([^\]]{1,128})\]/);
  const failed = /\bAUTHENTICATION_FAILED\b/.test(text) || /\bauthentication of '[^']{1,128}' [^\n]{0,60}failed\b/i.test(text);
  if (!est && !failed) return null;
  const who = est ? est[5] : text.match(/authentication of '([^']{1,128})'/)?.[1];
  const peer = est ? est[4] : text.match(/\bfrom (\d{1,3}(?:\.\d{1,3}){3})\b/)?.[1];
  // The peer identity is a user name for a road-warrior and an address or a
  // host name for a site-to-site tunnel; only the first is a user.
  const isPerson = !!who && !/^(?:\d{1,3}(?:\.\d{1,3}){3}|%any)$/.test(who) && !/^[\w-]+\.[\w.-]+$/.test(who);
  return {
    timestamp: h.ts, source: "strongswan",
    level: failed ? "warn" : "info",
    category: "vpn",
    message: `strongSwan: ${text}`.slice(0, 400),
    sourceIp: safeIp(peer),
    user: safeUser(isPerson ? who : undefined),
    hostname: h.host,
    action: failed ? "login_failed" : "login",
    fields: est ? { connection: est[1], peerIdentity: est[5].slice(0, 128) } : undefined,
    rawLine: line, parserUsed: "strongswan",
  };
}

/**
 * MikroTik RouterOS account lines. RouterOS prefixes a message with its
 * topics — `system,error,critical login failure for user admin from <addr> via ssh`,
 * `system,info,account user admin logged in from <addr> via winbox` — and has
 * no program tag, so the syslog reader took the router's name for the program.
 */
export function readMikrotikAccountRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const h = _hdr3164(line);
  if (!h) return null;
  const fail = h.body.match(/^(system,[a-z,]{3,40}) login failure for user (\S{1,128}) from ([0-9a-fA-F.:]{3,45}) via (\S{1,24})\s*$/);
  const sess = fail ? null : h.body.match(/^(system,[a-z,]{3,40}) user (\S{1,128}) logged (in|out) from ([0-9a-fA-F.:]{3,45}) via (\S{1,24})\s*$/);
  if (!fail && !sess) return null;
  return {
    timestamp: h.ts, source: "mikrotik",
    level: fail ? "warn" : "info",
    category: "authentication",
    message: `RouterOS ${h.body.slice(h.body.indexOf(" ") + 1)}`.slice(0, 300),
    sourceIp: safeIp(fail ? fail[3] : sess![4]),
    user: safeUser(fail ? fail[2] : sess![2]),
    hostname: h.host,
    action: fail ? "login_failed" : sess![3] === "in" ? "login" : "logout",
    fields: { service: fail ? fail[4] : sess![5], topics: fail ? fail[1] : sess![1] },
    rawLine: line, parserUsed: "mikrotik",
  };
}

function _adcTime(line: string): { ts: Date; host?: string } {
  const hd = line.match(/(\d{2})\/(\d{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+GMT)?\s+(\S+)\s+\d+-PPE-\d+\s+:/);
  return hd ? { ts: new Date(Date.UTC(+hd[3], +hd[1] - 1, +hd[2], +hd[4], +hd[5], +hd[6])), host: hd[7] } : { ts: new Date() };
}

/**
 * Citrix ADC command audit: `… : default UI CMD_EXECUTED <n> 0 :  User nsroot -
 * Remote_ip 10.1.2.3 - Command "add system user x" - Status "Success"`. This is
 * the appliance's record of every configuration command. The dispatcher only
 * offered the ADC reader lines naming SSLVPN / AAA / APPFW, so the one record
 * that says who changed the appliance was stored as unparsed text.
 */
export function readCitrixAdcCommandRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/\d+-PPE-\d+\s+:\s+(\S{1,64})\s+(UI|CLI|GUI|API)\s+CMD_EXECUTED\s+\d+\s+\d+\s+:\s+User\s+(\S{1,128})\s+-\s+Remote_ip\s+([0-9a-fA-F.:]{3,45})\s+-\s+Command\s+"([^"]{0,1000})"\s+-\s+Status\s+"([^"]{0,200})"/);
  if (!m) return null;
  const t = _adcTime(line);
  const ok = /^success/i.test(m[6]);
  const verb = m[5].trim().split(/\s+/)[0].toLowerCase();
  const changes = /^(?:add|set|rm|unset|bind|unbind|enable|disable|save|clear|rename|import|update|install|force|reboot|shutdown|link|unlink|create)$/.test(verb);
  return {
    timestamp: t.ts, source: "citrix-adc", ...(t.host ? { hostname: t.host } : {}),
    level: ok ? (changes ? "info" : "info") : "warn",
    category: "audit",
    message: `Citrix ADC ${m[2]} command by ${m[3]} from ${m[4]}: ${m[5].slice(0, 400)} [${m[6].slice(0, 80)}]`,
    sourceIp: safeIp(m[4]), user: safeUser(m[3]),
    action: changes ? "config_change" : "command",
    fields: { command: m[5].slice(0, 500), outcome: ok ? "success" : "failure", partition: m[1], interface: m[2] },
    rawLine: line, parserUsed: "citrix-adc",
  };
}

/**
 * F5 BIG-IP: the two access records the existing reader left anonymous.
 *  - a failed management login: `httpd[n]: pam_audit: User=x tty=(unknown)
 *    host=1.2.3.4 failed to login after 1 attempts (…)`. Only the success form
 *    (the 01070417 AUDIT line) was read; this one fell to the key=value fallback
 *    with no address and no outcome.
 *  - APM access-policy lines: `apmd[n]: 0149xxxx:5: /Common/<profile>:Common:
 *    <session>: <text>` — the user name, the client address and the policy
 *    verdict (Logon_Deny) each arrive on their own line under one session id.
 */
export function readF5AccessRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const h = _hdr3164(line);
  if (!h) return null;
  const pam = h.body.match(/^(?:\w+\s+)?httpd\[\d+\]:\s+pam_audit:\s+User=(\S{1,128})\s+tty=\S+\s+host=([0-9a-fA-F.:]{3,45})\s+failed to login after (\d{1,4}) attempts/);
  if (pam) {
    return {
      timestamp: h.ts, source: "f5", level: "warn", category: "authentication",
      message: `F5 audit: management login failed for ${pam[1]} from ${pam[2]} after ${pam[3]} attempts`,
      sourceIp: safeIp(pam[2]), user: safeUser(pam[1]), hostname: h.host, action: "login_failed",
      fields: { outcome: "failure", attempts: Number(pam[3]) },
      rawLine: line, parserUsed: "f5",
    };
  }
  const apm = h.body.match(/^(?:\w+\s+)?apmd\[\d+\]:\s+(0149[0-9a-f]{4}):\d:\s+(\/[\w./-]{1,160}):(\w{1,64}):([0-9a-f]{6,40}):\s+(.{1,600})$/);
  if (!apm) return null;
  const text = apm[5];
  const user = text.match(/^Username '([^']{1,128})'/)?.[1];
  const verdict = text.match(/^Access policy result:\s+(\S{1,64})/)?.[1];
  const sess = text.match(/^New session from client IP ([0-9a-fA-F.:]{3,45})\b.{0,120}? at VIP ([0-9a-fA-F.:]{3,45})\b/);
  if (!user && !verdict && !sess) return null;
  const denied = verdict ? /deny/i.test(verdict) : false;
  return {
    timestamp: h.ts, source: "f5-bigip", level: denied ? "warn" : "info",
    category: verdict ? "authentication" : "vpn",
    message: `F5 APM ${apm[2]} session=${apm[4]}: ${text.slice(0, 300)}`,
    ...(sess ? { sourceIp: safeIp(sess[1]), destinationIp: safeIp(sess[2] !== sess[1] ? sess[2] : undefined) } : {}),
    ...(user ? { user: safeUser(user) } : {}),
    hostname: h.host,
    ...(verdict ? { action: denied ? "login_failed" : "login" } : sess ? { action: "session_start" } : {}),
    fields: { sessionId: apm[4], accessProfile: apm[2], logCode: apm[1], ...(verdict ? { outcome: denied ? "failure" : "success", policyResult: verdict } : {}) },
    rawLine: line, parserUsed: "f5",
  };
}

/**
 * Cisco IOS XR and NX-OS write the same %FACILITY-SEVERITY-MNEMONIC as IOS but
 * around it differently. IOS XR prefixes the node (`RP/0/RSP0/CPU0:Jul  2
 * 10:00:00.123 UTC: SSHD_[65811]: %SECURITY-SSHD-4-INFO_FAILURE : …`) and puts
 * a space before the colon, which no reader matched — every IOS XR line was
 * stored unparsed. NX-OS reaches the IOS reader, but a failed login
 * (%AUTHPRIV-3-SYSTEM_MSG: pam_aaa:Authentication failed) and a configuration
 * session (%VSHD-5-VSHD_SYSLOG_CONFIG_I) came out as generic network events.
 */
export function readCiscoXrNxosRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const xr = line.match(/\b((?:RP|LC)\/\d{1,2}\/\w{1,8}\/CPU\d):([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})(?:\.\d{1,6})?(?:\s+[A-Z]{2,5})?:\s+(\S{1,48})\[\d+\]:\s+%([A-Z0-9_]{2,24})-([A-Za-z0-9_]{2,24})-(\d)-([A-Z0-9_]{2,40})\s+:\s+(.{1,900})$/);
  const nx = xr ? null : line.match(/(?:^|[\s:>])(\d{4}\s+)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})(?:\s+[A-Z]{2,5})?:\s+%(AUTHPRIV|VSHD|AAA|SECURITYD)-(\d)-([A-Z0-9_]{2,40}):\s+(.{1,900})$/);
  if (!xr && !nx) return null;
  const msg = xr ? xr[8] : nx![6];
  const fac = xr ? `${xr[4]}-${xr[5]}` : nx![3];
  const mnem = xr ? xr[7] : nx![5];
  const sev = Number(xr ? xr[6] : nx![4]);
  const ts = _parseRfc3164Utc(xr ? xr[2] : nx![2]) ?? new Date();
  let user = msg.match(/\buser '([^']{1,128})'/i)?.[1];
  let ip = msg.match(/\bfrom '([0-9a-fA-F.:]{3,45})'/)?.[1];
  let action: string | undefined, category = "network", command: string | undefined;
  if (xr) {
    if (/^(?:INFO_FAILURE|AUTHEN_FAILED)$/.test(mnem) || /^Failed authentication attempt/.test(msg)) { action = "login_failed"; category = "authentication"; }
    else if (/^(?:INFO_SUCCESS|AUTHEN_SUCCESS)$/.test(mnem) || /^Successfully authenticated user/.test(msg)) { action = "login"; category = "authentication"; }
    else if (mnem === "DB_COMMIT" || mnem === "CONFIG_I") { action = "config_change"; category = "audit"; }
  } else {
    const fail = msg.match(/^pam_aaa:Authentication failed (?:for user (\S{1,128}) )?from ([0-9a-fA-F.:]{3,45})/);
    const cfg = msg.match(/^Configured from \S{1,32} by (\S{1,128}) on ([0-9a-fA-F.:]{3,45})@/);
    const acct = msg.match(/^(?:update|start|stop):([0-9a-fA-F.:]{3,45})@[^:]{1,32}:([^:]{1,128}):(.{1,600})$/);
    if (fail) { action = "login_failed"; category = "authentication"; user = fail[1]; ip = fail[2]; }
    else if (cfg) { action = "config_change"; category = "audit"; user = cfg[1]; ip = cfg[2]; }
    else if (mnem === "AAA_ACCOUNTING_MESSAGE" && acct) { action = "command"; category = "audit"; ip = acct[1]; user = acct[2]; command = acct[3].trim(); }
    else return null; // leave every other NX-OS line to the IOS reader that already takes it
  }
  return {
    timestamp: ts, source: `cisco-${fac.toLowerCase()}`,
    level: action === "login_failed" ? "warn" : sev <= 3 ? "error" : sev === 4 ? "warn" : action === "config_change" ? "info" : "info",
    category,
    message: `%${fac}-${sev}-${mnem}: ${msg.slice(0, 500)}`,
    sourceIp: safeIp(ip), user: safeUser(user),
    ...(action ? { action } : {}),
    fields: { mnemonic: mnem, facility: fac, ...(xr ? { node: xr[1], process: xr[3] } : {}), ...(command ? { command: command.slice(0, 500) } : {}),
              ...(action === "login" || action === "login_failed" ? { outcome: action === "login" ? "success" : "failure" } : {}) },
    rawLine: line, parserUsed: "cisco",
  };
}

/**
 * Infoblox NIOS administrator audit: `httpd: 2026-07-02 10:00:03.123Z [admin]:
 * Login_Denied - - to=AdminConnector ip=1.2.3.4 info=Local apparently_via=GUI`,
 * and `[admin]: Created|Modified|Deleted <object> …`. The grid's DNS and DHCP
 * lines were read; the record of who signed in to the grid and what they
 * changed fell to the key=value fallback with no user and no outcome.
 */
export function readInfobloxAuditRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const h = _hdr3164(line);
  if (!h) return null;
  const m = h.body.match(/^httpd(?:\[\d+\])?:\s+(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z?)\s+\[([^\]]{1,128})\]:\s+(Login_Denied|Login_Allowed|First_Login|Logout|Password_Reset_Error|Created|Modified|Deleted|Called)\b\s*(.{0,700})$/);
  if (!m) return null;
  const verb = m[3], rest = m[4];
  const isAuth = /^(?:Login_|First_Login|Logout|Password_Reset)/.test(verb);
  const action = verb === "Login_Denied" || verb === "Password_Reset_Error" ? "login_failed" : verb === "Login_Allowed" || verb === "First_Login" ? "login"
    : verb === "Logout" ? "logout" : verb === "Created" ? "create" : verb === "Modified" ? "modify" : verb === "Deleted" ? "delete" : "command";
  const t = vendorTime(/Z$/.test(m[1]) ? m[1].replace(" ", "T") : m[1].replace(" ", "T") + "Z");
  const via = rest.match(/\bapparently_via=(\S{1,32})/)?.[1];
  const group = rest.match(/\bgroup=(\S{1,128})/)?.[1];
  return {
    timestamp: t && !isNaN(t.getTime()) ? t : h.ts, source: "infoblox",
    level: action === "login_failed" || action === "delete" ? "warn" : isAuth ? "info" : "info",
    category: isAuth ? "authentication" : "audit",
    message: `Infoblox audit: ${m[2]} ${verb} ${rest.replace(/^[-\s]+/, "").slice(0, 400)}`.trim(),
    sourceIp: safeIp(rest.match(/\bip=([0-9a-fA-F.:]{3,45})/)?.[1]), user: safeUser(m[2]), hostname: h.host,
    action,
    fields: { ...(isAuth ? { outcome: action === "login_failed" ? "failure" : "success" } : {}), ...(via ? { via } : {}), ...(group ? { group } : {}) },
    rawLine: line, parserUsed: "infoblox-nios",
  };
}

/** Junos sshd: `SSHD_LOGIN_FAILED: Login failed for user 'x' from host '1.2.3.4'` — read as an sshd line with no outcome. */
export function readJunosSshdRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const h = _hdr3164(line);
  if (!h) return null;
  const m = h.body.match(/^sshd\[\d+\]:\s+SSHD_LOGIN_FAILED:\s+Login failed for user '([^']{1,128})' from host '([0-9a-fA-F.:]{3,45})'/);
  if (!m) return null;
  return {
    timestamp: h.ts, source: "juniper", level: "warn", category: "authentication",
    message: `SSHD_LOGIN_FAILED: Login failed for user '${m[1]}' from host '${m[2]}'`,
    sourceIp: safeIp(m[2]), user: safeUser(m[1]), hostname: h.host, action: "login_failed",
    fields: { outcome: "failure", service: "ssh" },
    rawLine: line, parserUsed: "juniper",
  };
}

/**
 * tac_plus (TACACS+ daemon): `tac_plus[n]: login failure: <user> <address>
 * (<address>) <tty>`. The server that authenticates every network-device
 * administrator; its failures were generic syslog with no account or outcome.
 */
export function readTacPlusRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const h = _hdr3164(line);
  if (!h) return null;
  const m = h.body.match(/^tac_plus(?:\[\d+\])?:\s+login failure:\s+(\S{1,128})\s+([0-9a-fA-F.:]{3,45})\s+\(([0-9a-fA-F.:]{3,45})\)(?:\s+(\S{1,32}))?/);
  if (!m) return null;
  return {
    timestamp: h.ts, source: "tac_plus", level: "warn", category: "authentication",
    message: `TACACS+ login failure: ${m[1]} from ${m[2]}${m[4] ? ` on ${m[4]}` : ""}`,
    sourceIp: safeIp(m[2]), user: safeUser(m[1]), hostname: h.host, action: "login_failed",
    fields: { outcome: "failure", service: "tacacs" },
    rawLine: line, parserUsed: "tacacs",
  };
}
