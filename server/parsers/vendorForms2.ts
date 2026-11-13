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
