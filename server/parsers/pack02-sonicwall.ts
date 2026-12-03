// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack02-sonicwall).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import {
  NormalizedLog, _cbProcessFields, _flexibleEventTime, _isJsonDoc, _kvZoneSuffix, _parseRfc3164Utc, _yearlessUtcMs, checkPointSeverityLevel, decodeXmlEntities, extractHashIocs,
  extractIPs, extractTimestamp, normalizeAction, normalizeLevel, parseSeverityFromPRI, safeIp, safePort, safeProto,
  safeUser, worstLevel, vendorTime, _OPENVPN_CLIENT_PREFIX, targetPrincipal} from "./common";
import { _isMsgtrkRow } from "./pack03-apache-tomcat";
import { parseSharePointAudit } from "./pack16-batch-33-json-parsers-email-security-pam-ide";


// ══════════════════════════════════════════════════════════════════════════════
// 32. SonicWall
// ══════════════════════════════════════════════════════════════════════════════

export function parseSonicWall(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("id=firewall") && !line.includes("id=sslvpn") && !/\bsn=\b/.test(line)) return null;
  const fields: Record<string, string> = {};
  const kvRe = /(\w+)=(?:"([^"]*)"|(\S+))/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) fields[kv[1]] = kv[2] || kv[3];

  // SonicWall src/dst are "ip:port:iface" triples (e.g. 10.50.1.30:52344:X0)
  // — split out the address and port, tolerating bare-IP values too.
  const triple = (v?: string) => {
    const t = v?.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?(?::\w+)?$/);
    return t ? { ip: t[1], port: safePort(t[2])} : { ip: v, port: undefined};
  };
  const src = triple(fields.src);
  const dst = triple(fields.dst);

  return {
    timestamp: fields.time ? vendorTime(fields.time) : new Date(),
    // SonicWall pri= is a syslog SEVERITY (0=Emergency … 7=Debug, lower = more severe),
    // NOT the higher-is-worse numeric scale normalizeLevel assumes — feeding pri straight
    // in inverted it (pri=1 Alert → "debug", the default pri=6 Informational → "warn").
    // Map via parseSeverityFromPRI, whose severity = pri & 7 equals a bare 0-7 pri.
    source: "sonicwall",
    level: (() => { const p = parseInt(fields.pri ?? "", 10); return Number.isFinite(p) ? parseSeverityFromPRI(p).level : "info"; })(),
    // A login event is about a person, not a packet. "Administrator login
    // denied due to bad credentials" was filed as a firewall event with the
    // verdict "allowed" — the text has "denied", the test looked for "deny".
    category: fields.id === "sslvpn" ? "vpn" : /\blog(?:in|on)\b|\bauthenticat/i.test(fields.msg || "") ? "authentication" : "firewall",
    message: fields.msg || line, sourceIp: safeIp(src.ip), destinationIp: safeIp(dst.ip),
    port: safePort(fields.dstport ? parseInt(fields.dstport) : dst.port ?? src.port),
    // proto is "tcp/https" / "icmp/8" — keep the transport half.
    protocol: safeProto(fields.proto?.split("/")[0]),
    action: fields.fw_action && fields.fw_action !== "NA" ? fields.fw_action
      : /\blog(?:in|on)\b[^.]{0,60}\b(?:denied|failed|failure|rejected|locked)|\b(?:failed|unsuccessful)\b[^.]{0,30}\blog(?:in|on)\b|\bbad credentials\b/i.test(fields.msg || "") ? "login_failed"
      : /drop|den(?:y|ied)|block|reject/i.test(fields.msg || "") ? "blocked" : "allowed",
    user: safeUser(fields.usr), rawLine: line, parserUsed: "sonicwall",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 33. pfSense / OPNsense (filterlog CSV)
// ══════════════════════════════════════════════════════════════════════════════

export function parsePfSense(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // filterlog: 5,,,1000000103,em0,match,block,in,4,...srcIP,dstIP,...
  const m = line.match(/filterlog\[?\d*\]?:\s*(.*)/);
  if (!m) return null;
  const f = m[1].split(",");
  // We index up to f[21] below — accept lines with at least 22 fields.
  // Real pfSense filterlog lines have 25+ fields; bumping the gate from
  // <18 to <22 prevents undefined-access crashes on truncated lines while
  // still capturing the common case.
  if (f.length < 22) return null;

  const action = f[6]; // block, pass
  // The column layout diverges after the IP-version field (f[8]):
  //   IPv4: tos,ecn,ttl,id,offset,flags,protoId,protoText(16),len,src(18),dst(19),srcport(20),dstport(21)
  //   IPv6: class,flowlabel,hlim,protoText(12),protoId(13),len,src(15),dst(16),srcport(17),dstport(18)
  const isV6 = f[8] === "6";
  // The syslog header carries the event's own time — filterlog was stamped
  // with ingest time, which breaks time-ordered views and windowed rules.
  // RFC-3164 headers are yearless; reuse the same inference klog gets.
  let pfTs = new Date();
  const hdr = line.match(/^(?:<\d+>)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/);
  if (hdr) {
    const mon = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"].indexOf(hdr[1]);
    if (mon >= 0) {
      const t = new Date(_yearlessUtcMs(mon, Number(hdr[2]), Number(hdr[3]), Number(hdr[4]), Number(hdr[5]), 0, 0));
      if (Number.isFinite(t.getTime())) pfTs = t;
    }
  }
  return {
    timestamp: pfTs, source: "pfsense",
    level: action === "block" ? "warn" : "info", category: "firewall",
    // `message` was the raw CSV — thirty comma-separated tokens in which the
    // parser had ALREADY located the interface, the direction, the tracker and
    // the endpoints, and then showed none of them. The tracker is the id an
    // administrator types into the pfSense rule list to find which rule fired,
    // and it was reachable only by counting commas.
    message: [`${action === "block" ? "block" : "pass"} ${f[7] === "in" ? "inbound" : f[7] === "out" ? "outbound" : (f[7] || "")}`.trim(),
              f[4] ? `on ${f[4]}` : "",
              (isV6 ? f[15] : f[18]) && (isV6 ? f[16] : f[19])
                ? `${isV6 ? f[15] : f[18]}${(isV6 ? f[17] : f[20]) ? ":" + (isV6 ? f[17] : f[20]) : ""} → ${isV6 ? f[16] : f[19]}${(isV6 ? f[18] : f[21]) ? ":" + (isV6 ? f[18] : f[21]) : ""}` : "",
              (isV6 ? f[12] : f[16]) ? `proto=${isV6 ? f[12] : f[16]}` : "",
              f[3] ? `tracker=${f[3]}` : "",
              f[5] && f[5] !== "match" ? `reason=${f[5]}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(isV6 ? f[15] : f[18]), destinationIp: safeIp(isV6 ? f[16] : f[19]),
    port: safePort(isV6 ? f[18] : f[21]), protocol: safeProto(isV6 ? f[12] : f[16]),
    action: action === "block" ? "blocked" : "allowed",
    fields: {
      ...(f[3] ? { ruleName: String(f[3]).slice(0, 32) } : {}),
      ...(f[4] ? { interface: String(f[4]).slice(0, 32) } : {}),
      ...(f[7] ? { direction: f[7] === "in" ? "inbound" : f[7] === "out" ? "outbound" : String(f[7]).slice(0, 16) } : {}),
    },
    rawLine: line, parserUsed: "pfsense",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 34. Sophos UTM/XG/Firewall
// ══════════════════════════════════════════════════════════════════════════════

export function parseSophos(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Any ONE of these was enough, and `srcip=`/`dstip=` alone belong to no
  // vendor — FortiGate and half a dozen other firewalls emit them — so this
  // claimed FortiGate traffic logs, Tufin change records and a BACnet OT line
  // when called directly. The dispatch pre-filter already requires Sophos's
  // record shape (`device=` WITH `srcip=`, or `log_type=` with it); mirror that
  // here so the parser is safe on any call path, not just the one it has today.
  if (!/\bdevice=[^]*\bsrcip=|\blog_type=[^]*\bsrcip=/.test(line)) return null;
  const fields: Record<string, string> = {};
  // `"?([^"\s]+)"?` accepts an opening quote and then forbids whitespace, so a
  // quoted value was cut at its first space — in a GENERIC scanner, meaning
  // every field of every record this parser reads, not one field. Verified
  // against this tree: `user_name="John Doe"` filed the principal as "John",
  // and `msg="ProxyDeny: HTTP Request categories"` became the message
  // "ProxyDeny:". Firewalls quote exactly the values that contain spaces —
  // rule names, application names, policy names, display names, the message.
  //
  // This is the same quote-aware form the other three generic KV scanners in
  // this codebase already use (pack01-cef twice, and line 22 of this very
  // file); an unquoted value still matches as `\S+`, exactly as before.
  const kvRe = /(\w+)=(?:"([^"]*)"|(\S+))/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) fields[kv[1]] = kv[2] ?? kv[3];
  if (!fields.device && !fields.srcip && !fields.log_type) return null;

  return {
    // SFOS states its zone in a field of its own, `timezone="UTC"`, one token
    // along from the date and time this reads — and it was read by nothing, so
    // `new Date("<date> <time>")` was the COLLECTOR's local time. Verified
    // against this tree: a deny logged at 09:15:44 UTC filed itself at 13:15:44
    // UTC on a New York collector. The same defect was fixed for the other
    // SFOS parser earlier; this instance sits behind a different dispatch path
    // and no corpus record reached it, so the sweep that found the first one
    // did not see this one.
    timestamp: fields.date && fields.time ? vendorTime(`${fields.date} ${fields.time}${_kvZoneSuffix(line)}`) : new Date(),
    source: "sophos", level: normalizeLevel(fields.severity || fields.priority || "6"),
    category: fields.log_type || fields.log_subtype || "firewall",
    message: fields.message || fields.reason || line,
    sourceIp: safeIp(fields.srcip || fields.src), destinationIp: safeIp(fields.dstip || fields.dst),
    port: safePort(fields.dstport ? parseInt(fields.dstport) : undefined),
    action: fields.action || fields.fw_rule_action,
    user: safeUser(fields.user || fields.username), rawLine: line, parserUsed: "sophos",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 35. WatchGuard Firebox
// ══════════════════════════════════════════════════════════════════════════════

export function parseWatchGuard(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("msg_id=") && !line.includes("Firebox")) return null;
  const fields: Record<string, string> = {};
  // `"?([^"\s]+)"?` accepts an opening quote and then forbids whitespace, so a
  // quoted value was cut at its first space — in a GENERIC scanner, meaning
  // every field of every record this parser reads, not one field. Verified
  // against this tree: `user_name="John Doe"` filed the principal as "John",
  // and `msg="ProxyDeny: HTTP Request categories"` became the message
  // "ProxyDeny:". Firewalls quote exactly the values that contain spaces —
  // rule names, application names, policy names, display names, the message.
  //
  // This is the same quote-aware form the other three generic KV scanners in
  // this codebase already use (pack01-cef twice, and line 22 of this very
  // file); an unquoted value still matches as `\S+`, exactly as before.
  const kvRe = /(\w+)=(?:"([^"]*)"|(\S+))/g;
  let kv;
  while ((kv = kvRe.exec(line)) !== null) fields[kv[1]] = kv[2] ?? kv[3];

  // Positional traffic/IPS form (no src_ip=/dst_ip= kv):
  //   msg_id="3000-0148" Allow 1-Trusted 0-External 60 tcp 20 127
  //   10.60.1.10 151.101.1.69 52344 443 ... (HTTPS-Outgoing-00) ...
  let srcIp = fields.src_ip, dstIp = fields.dst_ip, dstPort = fields.dst_port;
  let proto: string | undefined;
  if (!srcIp) {
    const pos = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,5})\s+(\d{1,5})\b/);
    if (pos) { srcIp = pos[1]; dstIp = pos[2]; dstPort = pos[4]; }
    proto = line.match(/\b\d+\s+(tcp|udp|icmp|esp|gre|igmp)\b/i)?.[1];
  }
  const isIps = /\bIPS:|signature_id=|signature_name=/i.test(line);
  return {
    timestamp: new Date(), source: "watchguard",
    level: /Deny|Drop/.test(line) ? "warn" : "info",
    category: isIps ? "ids" : "firewall",
    message: fields.msg || line, sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    protocol: safeProto(proto),
    action: /Deny|Drop/.test(line) ? "blocked" : "allowed",
    rawLine: line, parserUsed: "watchguard",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 36. F5 BIG-IP ASM/AFM/LTM
// ══════════════════════════════════════════════════════════════════════════════

export function parseF5BigIP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The BIG-IP audit log (message id 01070417) — logins and configuration changes:
  //   httpd[5123]: 01070417:5: AUDIT - user admin - RAW: httpd(pam_audit): user=admin(admin) partition=[All] level=Administrator tty=(unknown) host=203.0.113.7 attempts=1 start="…" end="…".
  //   httpd[5123]: 01070417:5: AUDIT - user jdoe - RAW: httpd(pam_audit): User=jdoe tty=(unknown) host=203.0.113.7 failed to login after 1 attempts (…).
  //   mcpd[4321]:  01070417:5: AUDIT - client tmsh, user admin - transaction #…-2 - object 0 - modify { … } [Status=Command OK]
  // None of these names ASM/AFM/tmm/ltm, so the line went to the generic
  // key=value scraper: user "admin(admin)", category "general", no verdict —
  // an administrator login to a load balancer read like any other log line.
  const au = line.match(/\b0107\d{4}:\d:\s+AUDIT\s+-\s+(.+)$/);
  if (au) {
    const text = au[1];
    const user = text.match(/\buser\s+([^\s,]+)\s+-/i)?.[1] ?? text.match(/\bUser=([^\s(]+)/i)?.[1];
    const host = text.match(/\bhost=([0-9a-fA-F.:]+)/)?.[1];
    const isPam = /pam_audit/.test(text);
    const failed = /failed to login|authentication failure|Status=Command Fail/i.test(text);
    const change = text.match(/-\s+(create|modify|delete)\s+\{/i)?.[1]?.toLowerCase();
    const role = text.match(/\blevel=([\w ]+?)\s+tty=/)?.[1];
    const dev = line.match(/^(?:<\d+>)?\w{3}\s+\d{1,2}\s[\d:]{8}\s(\S+)\s/)?.[1];
    return {
      timestamp: new Date(),
      source: "f5",
      level: failed ? "warn" : change === "delete" ? "warn" : "info",
      category: isPam ? "authentication" : "audit",
      message: `F5 audit: ${text.slice(0, 400)}`,
      sourceIp: safeIp(host),
      user: safeUser(user),
      hostname: dev,
      ...(isPam ? { action: failed ? "login_failed" : "login" } : change ? { action: change } : {}),
      fields: {
        ...(isPam || failed ? { outcome: failed ? "failure" : "success" } : {}),
        ...(role ? { role: role.trim().slice(0, 64) } : {}),
        ...(text.match(/\bclient\s+(\w+),/)?.[1] ? { client: text.match(/\bclient\s+(\w+),/)![1] } : {}),
      },
      rawLine: line,
      parserUsed: "f5",
    };
  }
  // CEF format from F5 — handled by CEF parser, this catches non-CEF
  if (/\b(ASM|AFM|tmm|ltm|apmd|httpd)\b/.test(line) && !line.includes("CEF:")) {
    // ASM request-log kv lines identify the attacker in ip_client= (the
    // first bare IP on the line is management_ip_address) and the verdict
    // in request_status= ("blocked"/"alerted"/"passed").
    const clientIp = line.match(/\bip_client="?([0-9a-fA-F.:]+)/i)?.[1];
    const destIp = line.match(/\bdest_ip="?([0-9a-fA-F.:]+)/i)?.[1];
    const destPort = line.match(/\bdest_port="?(\d+)/i)?.[1];
    const requestStatus = line.match(/\brequest_status="?(\w+)/i)?.[1];
    // ASM request logs carry the event time in date_time= — policy_apply_date=
    // is when the POLICY was deployed (often weeks earlier) and must not win.
    const eventTime = line.match(/\bdate_time="(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"/)?.[1];
    const unitHost = line.match(/\bunit_hostname="?([^",\s]+)"?/)?.[1];
    const asmUser = line.match(/\busername="([^"]+)"/)?.[1];
    const asmSev = line.match(/\bseverity="(\w+)"/i)?.[1];
    // ASM's own field names, all quoted in its request log.
    const asmViolations = line.match(/\bviolations="([^"]*)"/i)?.[1] || undefined;
    const asmAttackType = line.match(/\battack_type="([^"]*)"/i)?.[1] || undefined;
    const asmSigNames = line.match(/\bsig_names="([^"]*)"/i)?.[1] || undefined;
    const asmSigIds = line.match(/\bsig_ids="([^"]*)"/i)?.[1] || undefined;
    const asmSupportId = line.match(/\bsupport_id="([^"]*)"/i)?.[1] || undefined;
    const asmPolicy = line.match(/\bpolicy_name="([^"]*)"/i)?.[1] || undefined;
    const asmUri = line.match(/\buri="([^"]*)"/i)?.[1] || undefined;
    const asmMethod = line.match(/\bmethod="([^"]*)"/i)?.[1] || undefined;
    return {
      timestamp: eventTime ? vendorTime(eventTime.replace(" ", "T") + "Z") : new Date(),
      source: "f5-bigip",
      level: /^(critical|emergency|alert|error)$/i.test(asmSev || "") ? "error"
        : /attack|violation|reject|error/i.test(line) ? "warn" : "info",
      category: /ASM|violation|attack/i.test(line) ? "waf" : "loadbalancer",
      // `message` was the raw ASM record — five hundred characters of quoted KV
      // in which every field an analyst needs is present and none is findable.
      // ASM states the violation, the signature that matched, the attack type
      // and the URI, and `support_id` is the identifier typed into the ASM UI
      // to pull the full request back. All of it was carried and none of it was
      // read, so a blocked SQL injection said only "an ASM line happened".
      message: [asmViolations ? `violation=${asmViolations}` : "",
                asmAttackType && asmAttackType !== asmViolations ? `attack=${asmAttackType}` : "",
                asmSigNames ? `sig="${asmSigNames}"` : "",
                asmMethod && asmUri ? `${asmMethod} ${asmUri}` : asmUri || "",
                requestStatus ? `status=${requestStatus}` : "",
                asmPolicy ? `policy=${asmPolicy}` : "",
                asmSupportId ? `support_id=${asmSupportId}` : ""]
               .filter(Boolean).join(" ") || line,
      sourceIp: safeIp(clientIp ?? extractIPs(line)[0]),
      destinationIp: safeIp(destIp ?? (clientIp ? undefined : extractIPs(line)[1])),
      port: safePort(destPort),
      user: asmUser && asmUser !== "N/A" ? safeUser(asmUser) : undefined,
      hostname: unitHost,
      action: requestStatus?.toLowerCase(),
      fields: (() => {
        const f: Record<string, string | number> = {};
        if (asmViolations) f.violation = asmViolations.slice(0, 200);
        if (asmAttackType) f.attackType = asmAttackType.slice(0, 100);
        if (asmSigNames) f.signatureName = asmSigNames.slice(0, 200);
        if (asmSigIds) f.signatureId = asmSigIds.slice(0, 100);
        if (asmSupportId) f.supportId = asmSupportId.slice(0, 40);
        if (asmPolicy) f.policyName = asmPolicy.slice(0, 128);
        if (asmUri) f.requestUrl = asmUri.slice(0, 500);
        if (asmMethod) f.httpMethod = asmMethod.slice(0, 16);
        return Object.keys(f).length ? f : undefined;
      })(),
      rawLine: line, parserUsed: "f5",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 37. Snort Alert Log
// ══════════════════════════════════════════════════════════════════════════════

export function parseSnort(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Three common Snort/Suricata fast.log shapes:
  //   A. "[**] [SID] msg [**] [...] {PROTO} <src>:<port> -> <dst>:<port>"
  //   B. "[**] [SID] msg [**] [...] <date> <src>:<port> -> <dst>:<port> PROTO ..."
  //   C. syslog wrap "snort[pid]: [SID] msg {PROTO} <src> -> <dst>"
  //      Newer Snort/IDS exporters drop the [**] markers entirely; this
  //      shape is what most production deployments emit via syslog now.
  let m = line.match(/\[\*\*\]\s+\[(\d+:\d+:\d+)\]\s+(.*?)\s+\[\*\*\].*?\{(\w+)(?::\d+)?\}\s+(\S+)\s+->\s+(\S+)/);
  let proto: string;
  let msg: string;
  let src: string;
  let dst: string;
  let sid: string;
  if (m) {
    sid = m[1]; msg = m[2]; proto = m[3]; src = m[4]; dst = m[5];
  } else {
    m = line.match(/\[\*\*\]\s+\[(\d+:\d+:\d+)\]\s+(.*?)\s+\[\*\*\].*?(\d{1,3}(?:\.\d{1,3}){3}:\d+|\[[0-9a-f:]+\]:\d+)\s+->\s+(\S+?)\s+(TCP|UDP|ICMP|GRE|ESP|IP)\b/i);
    if (m) {
      sid = m[1]; msg = m[2]; src = m[3]; dst = m[4]; proto = m[5];
    } else {
      // Shape C: bare "snort[pid]: [SID] msg {PROTO} src -> dst"
      //
      // The tag test used to be `snort…[pid]:` — the program name had to be
      // literally `snort` AND a PID had to be present. Suricata, which is the
      // more widely deployed of the two and whose `outputs: - syslog:` emits
      // this exact fast-alert grammar, tags its lines `suricata`, so not one of
      // its syslog-shipped alerts matched here. It fell through to syslog3164:
      // an ET TROJAN alert at `[Priority: 1]` reached storage with no vendor
      // (22 shipped rules read `source`), no `ids` category, no sid in
      // `application`, no classification, and none of the src/dst/port/proto
      // this parser extracts — and with the priority-derived level gone, so the
      // grading came from whatever PRI the sensor happened to ship with.
      // Snort 3 under systemd also logs with a plain `snort:` tag and no PID,
      // which missed for the second reason. The rest of the pattern —
      // `[gid:sid:rev]` then `{PROTO}` then `src -> dst` — is specific enough
      // to carry the match on its own.
      m = line.match(/\b(?:snort|suricata)(?:[-\w]*)?(?:\[\d+\])?:\s+\[(\d+:\d+:\d+)\]\s+(.*?)\s+\{(\w+)\}\s+(\S+)\s+->\s+(\S+)/i);
      if (!m) return null;
      sid = m[1]; msg = m[2]; proto = m[3]; src = m[4]; dst = m[5];
    }
  }
  const [srcIp, srcPort] = src.split(":");
  const [dstIp, dstPort] = dst.split(":");
  const priority = line.match(/Priority:\s*(\d)/)?.[1];
  // Classification often follows in "[Classification: ...]" — surface it
  // so analysts don't have to grep the message field for the alert taxonomy.
  const classification = line.match(/\[Classification:\s*([^\]]+?)\s*\]/)?.[1];

  // Snort/Suricata fast.log lines lead with a yearless `MM/DD-HH:MM:SS.ffffff`
  // timestamp. extractTimestamp has no branch for it (its ISO/RFC3164/epoch matchers
  // all miss), so a directly-ingested fast.log alert fell through to new Date() —
  // stamping EVERY such alert at ingest time and breaking time-ordering/correlation
  // windows for batch or delayed ingestion. Parse it here (year inferred, UTC — the
  // same deterministic approach as the RFC3164 path), localized to the Snort parser
  // so no other parser's timestamp handling is affected. Falls back to
  // extractTimestamp for the syslog-wrapped shape (whose envelope timestamp it
  // catches upstream) and any non-matching line.
  const fastTs = line.match(/^(\d{2})\/(\d{2})-(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?/);
  let timestamp: string;
  if (fastTs) {
    const [, mo, dd, hh, mi, ss, frac] = fastTs;
    const ms = frac ? Math.round(Number(`0.${frac}`) * 1000) : 0;
    // Snort/Suricata fast-alert carries MM/DD but no year — same yearless
    // inference as RFC-3164, so an alert replayed from a spool after the date
    // has passed is not stamped into the future.
    const d = vendorTime(_yearlessUtcMs(Number(mo) - 1, Number(dd), Number(hh), Number(mi), Number(ss), ms, 0));
    timestamp = isNaN(d.getTime()) ? extractTimestamp(line) : d.toISOString();
  } else {
    timestamp = extractTimestamp(line);
  }

  return {
    timestamp,
    source: "snort",
    level: priority === "1" ? "error" : priority === "2" ? "warn" : "info",
    category: "ids",
    // Shape C — Snort 3's syslog output, which omits the `[**]` markers — makes
    // the message capture run all the way to `{PROTO}`, so it already CONTAINS
    // the `[Classification: …]` and `[Priority: N]` brackets. Appending the
    // separately-extracted classification then printed it twice. Strip the
    // brackets that have their own home before composing.
    message: (() => {
      const body = msg.replace(/\s*\[(?:Classification|Priority):[^\]]*\]/gi, "").trim();
      return classification ? `${body} [${classification}]` : body;
    })(),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort),
    protocol: safeProto(proto.toLowerCase()),
    // Snort SID `gid:sid:rev` is the signature identifier — promote it into
    // `application` so detection rules can pivot on it directly (ExQL
    // `application="1:1000001:1"`).
    //
    // `action` used to carry `alert src_port=45123`. The source port IS worth
    // keeping — the destination port already owns `port` — but `action` is the
    // VERDICT column, and stuffing a per-flow value into it did two things:
    // the string never normalised (`alert` alone maps to the canonical
    // `detect`, `alert src_port=…` does not), so every rule keying an outcome
    // was blind to every Snort/Suricata fast-log alert that had a source port;
    // and because the port differs per flow, grouping by `action` produced one
    // bucket per alert. The port belongs in `fields`, which exists for exactly
    // this. Stump Industries, LLC
    action: "alert",
    fields: srcPort ? { sourcePort: String(srcPort) } : undefined,
    application: `sid-${sid}`,
    rawLine: line,
    parserUsed: "snort",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 38-39. SentinelOne / Carbon Black (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseSentinelOne(obj: any): NormalizedLog | null {
  if (!obj.agentDetectedAt && !obj.threatInfo && !obj.agentComputerName) return null;
  const threat = obj.threatInfo || obj;
  // SentinelOne's confidenceLevel is `malicious` / `suspicious` / `n/a` —
  // not a syslog severity. normalizeLevel() falls through to "info" on
  // those values, so every malicious detection was scoring `info`.
  // Map explicitly.
  const conf = String(threat.confidenceLevel ?? threat.threatInfo?.confidenceLevel ?? "").toLowerCase();
  const level: "error" | "warn" | "info" =
      conf === "malicious" ? "error"
    : conf === "suspicious" ? "warn"
    : "info";
  return {
    timestamp: obj.agentDetectedAt ? vendorTime(obj.agentDetectedAt) : new Date(),
    source: "sentinelone",
    level,
    category: "edr",
    // The message was the threat NAME alone — "mimikatz.exe" — while the record
    // also stated the classification, the confidence, the path it was found at
    // and, most of all, whether SentinelOne had actually contained it. A threat
    // sitting at `not_mitigated` and one that was quarantined produced the
    // identical string.
    // A `firewallControl` event carries no threat object, so every branch below
    // fell through and the message rendered the literal word "threat" plus the
    // endpoint: "threat on S1-EP-40". The rule that fired, what it did and to
    // where were all sitting on the record — and, worse, a blocked outbound RDP
    // connection was labelled a threat detection, which it is not. The typed
    // columns were already right; only the sentence anyone reads was wrong.
    message: (obj.eventType === "firewallControl" || (!threat.threatName && !threat.classification && obj.ruleName))
      ? [`firewall ${obj.action || "event"}`,
         obj.ruleName ? `rule="${obj.ruleName}"` : "",
         obj.destinationIp
           ? `dst=${obj.destinationIp}${obj.destinationPort ? `:${obj.destinationPort}` : ""}` : "",
         obj.protocol ? `proto=${String(obj.protocol).toLowerCase()}` : "",
         (obj.agentRealtimeInfo?.agentComputerName || obj.agentComputerName)
           ? `on ${obj.agentRealtimeInfo?.agentComputerName || obj.agentComputerName}` : ""]
        .filter(Boolean).join(" ")
      : [threat.threatName || threat.classification || "threat",
              threat.classification && threat.classification !== threat.threatName
                ? `classification=${threat.classification}` : "",
              threat.confidenceLevel ? `confidence=${threat.confidenceLevel}` : "",
              threat.mitigationStatus ? `mitigation=${threat.mitigationStatus}` : "",
              threat.filePath ? `path=${String(threat.filePath).slice(0, 300)}` : "",
              (obj.agentRealtimeInfo?.agentComputerName || obj.agentComputerName)
                ? `on ${obj.agentRealtimeInfo?.agentComputerName || obj.agentComputerName}` : ""]
             .filter(Boolean).join(" ")
      || JSON.stringify(obj).substring(0, 300),
    // Cloud Funnel threat exports nest the agent identity/address under
    // agentDetectionInfo (agentIpV4 / agentComputerName / …LoggedInUserName).
    // `agentRealtimeInfo` was read for the hostname three lines below and not
    // here, so a v2.1 /threats record — the ordinary shape — named the endpoint
    // and then had no address to join it to.
    sourceIp: safeIp(obj.agentIpAddress || obj.agentIpV4 || obj.agentDetectionInfo?.agentIpV4
        || obj.agentRealtimeInfo?.agentIpV4)
      || obj.networkInterfaces?.[0]?.inet?.[0] || obj.sourceIp || obj.externalIp,
    // `threatInfo.initiatedBy` names WHAT started the detection — "agent_policy",
    // "cloud_detection", "console_user" — not WHO. Falling back to it put the
    // string "agent_policy" in the user column, which UEBA and every
    // groupBy-user rule then treat as a real principal: a fabricated identity
    // is worse than an empty field, because an empty field cannot be counted.
    // Only `console_user` names a person, and only then via the console user.
    user: safeUser(obj.agentLastLoggedInUserName
      || obj.agentDetectionInfo?.agentLastLoggedInUserName
      || obj.threatInfo?.processUser),
    // The v2.1 /threats API nests the endpoint under agentRealtimeInfo;
    // agentDetectionInfo holds detection-time state. Reading only the latter left
    // every threat record with NO hostname — nothing to pivot on, and nothing for
    // asset correlation to join.
    hostname: obj.agentComputerName
      || obj.agentRealtimeInfo?.agentComputerName
      || obj.agentDetectionInfo?.agentComputerName,
    // Prefer the explicit verdict (firewallControl action / mitigationStatus),
    // then the threat classification (Malware / Ransomware / etc.) as the
    // canonical action pivot for detection rules.
    // Raw `mitigationStatus` never reached the canonical buckets — fold it.
    // …and `not_mitigated` / `mitigation_failed` fell through as themselves,
    // words no outcome filter recognises. That is the same trap the Sophos path
    // hit: the one status meaning THE MALWARE IS STILL RUNNING sat outside the
    // verdict vocabulary while the harmless successful containment sat inside
    // it, so a rule asking "what did the endpoint product fail to stop" could
    // not see the answer. Map it to a recognised not-contained verdict.
    action: (() => {
      const ms = String(threat.mitigationStatus ?? "");
      if (obj.action === undefined && /^(?:not_mitigated|mitigation_failed|failed|unmitigated)$/i.test(ms)) {
        return "allow";   // detected and NOT contained
      }
      return normalizeAction(obj.action ?? threat.mitigationStatus ?? threat.classification ?? (conf || undefined));
    })(),
    // A `firewallControl` event is a NETWORK event carried on the same parser
    // as the threat exports, and its destination and port were dropped: "Block
    // outbound RDP" to 45.83.64.9:3389 could not be joined to the connection it
    // blocked, nor counted per destination port — which is the whole shape of
    // an outbound-RDP rule. Read only from the fields SentinelOne names on that
    // event type, so a threat export (which has no peer) gains nothing spurious.
    // Stump Industries, LLC
    destinationIp: safeIp(obj.destinationIp ?? obj.dstIp),
    port: safePort(obj.destinationPort ?? obj.dstPort),
    protocol: safeProto(obj.protocol),
    iocs: extractHashIocs(JSON.stringify(obj)),
    fields: {
      ...((obj.ruleName || threat.threatName || threat.classification)
        ? { findingType: String(obj.ruleName || threat.threatName || threat.classification).slice(0, 128) } : {}),
      ...(threat.filePath ? { filePath: String(threat.filePath).slice(0, 300) } : {}),
      ...(threat.mitigationStatus ? { remediationAction: String(threat.mitigationStatus).slice(0, 32) } : {}),
    },
    rawLine: JSON.stringify(obj),
    parserUsed: "sentinelone",
  };
}

export function parseCarbonBlack(obj: any): NormalizedLog | null {
  // CB Response watchlist hits wrap the matched process docs in a docs[]
  // array ({docs:[{process_name, hostname, username, watchlist_name}]}).
  const wlDoc = Array.isArray(obj.docs) ? obj.docs[0] : null;
  if (wlDoc && wlDoc.process_name && (wlDoc.watchlist_name || obj.watchlist_name || wlDoc.hostname)) {
    return {
      timestamp: wlDoc.timestamp ? vendorTime(wlDoc.timestamp) : new Date(),
      source: "carbonblack", level: "warn",
      category: "edr",
      message: `Watchlist ${wlDoc.watchlist_name || obj.watchlist_name || ""} hit: ${wlDoc.process_name} ${wlDoc.cmdline || ""}`.substring(0, 400),
      hostname: wlDoc.hostname,
      user: safeUser(wlDoc.username),
      action: "detected",
      fields: _cbProcessFields(wlDoc),
      iocs: extractHashIocs(JSON.stringify(obj)),
    rawLine: JSON.stringify(obj), parserUsed: "carbonblack",
    };
  }
  // Demand a CB-specific shape. Every signal here must be either uniquely
  // CB (cb_version, sensor_id, device_external_ip, conferdeploy alert URL,
  // a CB type token) or paired with another CB marker so a bare
  // 'watchlist_id' / 'process_guid' / 'computer_name' alone doesn't claim
  // unrelated JSON.
  const isCbType = typeof obj.type === "string"
    && /^(CB_ANALYTICS|WATCHLIST|HOST_BASED_FIREWALL|CONTAINER_RUNTIME|INTRUSION_DETECTION_SYSTEM)$/i.test(obj.type);
  const isCbUrl = typeof obj.alert_url === "string"
    && /conferdeploy|carbonblack|cb_alerts/i.test(obj.alert_url);
  const cbMarkers = [obj.watchlist_id, obj.sensor_id, obj.process_guid,
                     obj.device_name, obj.device_username, obj.device_internal_ip,
                     obj.device_external_ip, obj.device_id, obj.computer_name,
                     obj.reason, obj.alert_type, obj.create_time]
                    .filter(v => v !== undefined && v !== null).length;
  const hasStrong = obj.cb_version || isCbType || isCbUrl || obj.device_external_ip;
  if (!hasStrong && cbMarkers < 3) return null;
  return {
    timestamp: obj.create_time ? vendorTime(obj.create_time)
             : obj.timestamp ? vendorTime(typeof obj.timestamp === "number" && obj.timestamp < 1e12 ? obj.timestamp * 1000 : obj.timestamp)
             : new Date(),
    // CB Response grades a watchlist hit with `sensor_criticality`, not
    // `severity`, so a hit on a Credential Theft watchlist — procdump against
    // lsass.exe — defaulted to "medium" and arrived at `info`.
    source: "carbonblack",
    level: normalizeLevel(String(obj.severity ?? obj.sensor_criticality ?? "medium")),
    // Endpoint-event records (endpoint.event.procstart / .netconn / .filemod, the
    // bulk of CB Cloud's volume) carry neither `reason` nor `alert_type`, so the
    // message fell through to a raw JSON dump — the process, its command line and
    // its parent were present in the record but absent from the searchable text,
    // and process_username never reached `user` at all.
    category: "edr",
    // ADDITIVE, not an `||` chain. It used to read `reason || alert_type ||
    // [process fields]`, so any record carrying a `reason` never reached the
    // process context — and CB Cloud's `reason` is a generic sentence: "The
    // process was detected by a watchlist" is the entire normalized message for
    // an alert whose payload holds process_name, process_cmdline, the SHA256 and
    // a TERMINATE verdict. The one field with no discriminating content was
    // suppressing every field that had some, which silently disabled seven
    // shipped rules against this product.
    message: [
      obj.reason || obj.alert_type || obj.type || "",
      // WATCHLIST alerts carry no process_cmdline. `ioc_hit` is where the
      // evidence lives — for an ATT&CK Persistence hit it is literally
      // `reg add HKCU\...\CurrentVersion\Run`, and without it the message was
      // `WATCHLIST reg.exe sensor_action=ALLOW`: the registry key that IS the
      // persistence was absent, so no Run-key rule could match. `report_name`
      // is the watchlist that fired and `severity` is what a critical-alert
      // rule thresholds on.
      obj.report_name ? `report=${obj.report_name}` : "",
      obj.process_name || obj.process_path || "",
      obj.ioc_hit ? String(obj.ioc_hit).slice(0, 400) : "",
      obj.severity !== undefined && obj.severity !== null ? `severity=${obj.severity}` : "",
      // CB RESPONSE spells the command line `cmdline`, and the watchlist that
      // fired `watchlist_name`. The docs[] branch above already reads both
      // spellings; this flat branch read only the CB Cloud ones, so a
      // watchlist hit rendered as "watchlist.hit.process procdump64.exe" —
      // with `-ma lsass.exe`, the entire evidence of a credential dump, and
      // the name of the watchlist that caught it, both absent.
      obj.watchlist_name ? `watchlist=${obj.watchlist_name}` : "",
      obj.process_cmdline || obj.cmdline ? String(obj.process_cmdline || obj.cmdline).slice(0, 400) : "",
      obj.parent_name || obj.parent_path ? `parent=${obj.parent_name || obj.parent_path}` : "",
      obj.netconn_domain ? `domain=${obj.netconn_domain}` : "",
      obj.threat_cause_actor_name && obj.threat_cause_actor_name !== obj.process_name
        ? `actor=${obj.threat_cause_actor_name}` : "",
      obj.sensor_action ? `sensor_action=${obj.sensor_action}` : "",
    ].filter(Boolean).join(" ").trim()
      || JSON.stringify(obj).substring(0, 300),
    sourceIp: safeIp(obj.device_internal_ip || obj.device_external_ip || obj.sensor_ip
                     || obj.netconn_local_ipv4),
    user: safeUser(obj.device_username || obj.username || obj.process_username),
    // …and it spells the endpoint `hostname`, which was not among the read
    // spellings, so the machine a credential dump ran on was dropped — the one
    // field an analyst needs to act on the detection, and the entity a
    // threshold rule groups on.
    // Carbon Black Cloud writes device_name as DOMAIN\\HOST. The domain is not
    // part of the host's name: every other source calls the machine FIN-WS-014,
    // and "CORP\\FIN-WS-014" joins with none of them.
    hostname: typeof obj.device_name === "string" && obj.device_name
      ? obj.device_name.replace(/^[^\\\/\s]+\\(?=[^\\]+$)/, "")
      : (obj.computer_name || obj.hostname),
    // sensor_action is the CB Cloud enforcement verdict (TERMINATE / DENY /
    // ALLOW); run_state/threat_cause_vector never carry a verb.
    action: obj.sensor_action?.toLowerCase?.() || obj.sensor_action || obj.workflow?.state,
    iocs: extractHashIocs(JSON.stringify(obj)),
    rawLine: JSON.stringify(obj), parserUsed: "carbonblack",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 40-41. Okta / Cisco Duo (JSON)
// ══════════════════════════════════════════════════════════════════════════════

// Okta System Log severity is its own four-value scale, not syslog PRI.
function _oktaSeverity(v: unknown): "error" | "warn" | "info" | "debug" {
  const t = String(v ?? "").toUpperCase();
  return t === "ERROR" ? "error" : t === "WARN" ? "warn" : t === "DEBUG" ? "debug" : "info";
}

export function parseOkta(obj: any): NormalizedLog | null {
  // Bare eventType matches Argo workflows, Stripe events, GitHub webhooks,
  // etc. Demand the Okta-shaped outcome/published/legacyEventType wrapper
  // OR the actor.alternateId form (which is itself fairly distinctive).
  if (!obj.actor?.alternateId
      && !(obj.eventType && ((obj.outcome && typeof obj.outcome === "object") || obj.published || obj.legacyEventType || obj.authenticationContext))) {
    return null;
  }
  const isFailure = obj.outcome?.result === "FAILURE" || obj.outcome?.result === "DENY";
  // Okta target[] usually carries an AppInstance or User the event acted on;
  // surface the first app-shaped target as `application` so analysts can
  // see WHICH app the auth event was for (Salesforce vs Workday, etc.).
  const targetApp = Array.isArray(obj.target)
    ? obj.target.find((t: any) => t?.type === "AppInstance")?.displayName
       ?? obj.target[0]?.displayName
    : undefined;
  // target[] was read ONLY for an AppInstance displayName, so the target USER was
  // discarded. That is the whole signal for the admin-acting-on-someone-else
  // events: `user.mfa.factor.deactivate` naming a victim is MFA removal,
  // `user.account.update_password` / `user.lifecycle.*` naming another account is
  // account takeover prep. Those records came out carrying only the ACTOR, so a
  // rule could not tell whose MFA was stripped — or that anyone else was involved.
  const targetUsers = Array.isArray(obj.target)
    ? obj.target
        .filter((t: any) => t && (t.type === "User" || t.type === "AppUser"))
        .map((t: any) => t.alternateId || t.displayName)
        .filter((v: any): v is string => typeof v === "string" && !!v)
        .slice(0, 5)
    : [];
  const actorId = obj.actor?.alternateId || obj.actor?.displayName;
  // Only note the target when it is someone OTHER than the actor — a self-service
  // password change names the same principal twice and is not the interesting case.
  const otherTargets = targetUsers.filter((t: string) => t !== actorId);
  const detail = [
    obj.outcome?.reason || obj.displayMessage || "",
    otherTargets.length ? `target=${otherTargets.join(",")}` : "",
    targetApp ? `app=${targetApp}` : "",
    obj.client?.geographicalContext?.country ? `country=${obj.client.geographicalContext.country}` : "",
    obj.securityContext?.isProxy === true ? "proxy=true" : "",
  ].filter(Boolean).join(" ");
  return {
    timestamp: obj.published ? vendorTime(obj.published) : new Date(),
    // Okta STATES its own severity (DEBUG | INFO | WARN | ERROR) on every
    // System Log event, and it was ignored entirely: level came from whether
    // the outcome failed. So `user.account.lock` — a lockout after repeated
    // failed sign-ins, which Okta itself marks WARN — arrived as `info`,
    // because the lock SUCCEEDED. Take the worse of the vendor's rating and
    // the outcome; a failure is still at least a warning even when Okta files
    // it as INFO.
    source: "okta",
    level: worstLevel(isFailure ? "warn" : "info", _oktaSeverity(obj.severity)),
    category: "authentication",
    message: `${obj.eventType || "okta event"}${detail ? " " + detail : ""}`,
    sourceIp: safeIp(obj.client?.ipAddress),
    user: safeUser(obj.actor?.alternateId || obj.actor?.displayName),
    // Okta eventType is the canonical action — user.session.start /
    // user.account.lock / policy.evaluate_sign_on / etc. — detection rules
    // pivot on it directly.
    // Okta states the verdict in `outcome.result` (SUCCESS | FAILURE | DENY |
    // CHALLENGE). It was being dropped in favour of the event type, so a failed
    // login reported `action: "user.session.start"` — the same string a
    // successful one reports.
    action: /^(FAILURE|DENY|SKIPPED)$/i.test(String(obj.outcome?.result ?? ""))
      ? (/^DENY$/i.test(String(obj.outcome?.result)) ? "block" : "fail")
      : /^CHALLENGE$/i.test(String(obj.outcome?.result ?? "")) ? "challenge"
      : obj.eventType,
    fields: { operation: String(obj.eventType ?? ""),
              outcome: /^SUCCESS$/i.test(String(obj.outcome?.result ?? "")) ? "success"
                     : obj.outcome?.result ? "failure" : "success" },
    application: targetApp,
    rawLine: JSON.stringify(obj), parserUsed: "okta",
  };
}

export function parseDuo(obj: any): NormalizedLog | null {
  // Plain obj.result matches a vast space of webhook JSON. Require Duo
  // shapes: a factor in the Duo set, an access_device wrapper, or the
  // integration / username / event_type Duo always carries.
  const hasDuoFactor = typeof obj.factor === "string"
    && /^(push|sms|phone|passcode|duo_mobile_passcode|U2F|webauthn|hardware)/i.test(obj.factor);
  // `obj.event_type === undefined` as an escape means ANY record carrying an
  // event_type passes this guard, and guard 2 then only needs result/factor —
  // both universal. Rapid7 InsightIDR, Jamf and KnowBe4 records were all claimed
  // as Duo and emitted as "Duo blocked:  via " with every Duo field empty.
  // Duo's own event_type vocabulary is closed, so require membership in it
  // rather than mere presence.
  const duoEventType = typeof obj.event_type === "string"
    && /^(?:authentication|enrollment|administrator|telephony|offline_enrollment|activity|policy|trust_monitor)$/i.test(obj.event_type);
  if (!hasDuoFactor && !obj.integration && !obj.access_device && !obj.auth_device && !duoEventType) return null;
  // Duo's ADMINISTRATOR log has none of result/factor/integration — it carries
  // action + object + username — so the whole administrator stream failed this
  // guard and fell through to the generic JSON handler. That stream is where an
  // admin puts a user into MFA BYPASS, which turns second-factor enforcement
  // off for that account; it was being stored entirely unparsed.
  const duoAdmin = /^administrator$/i.test(String(obj.event_type ?? ""))
    && typeof obj.action === "string" && !!(obj.object || obj.username);
  if (!obj.result && !obj.factor && !obj.integration && !duoAdmin) return null;
  // Duo Admin API v2 emits `result` LOWERCASE (success/failure/denied/fraud/error)
  // — see the sibling v2 poller in edrCollectors.ts. The old uppercase compare
  // ("FAILURE"/"FRAUD") never matched real v2 input AND omitted `denied`, so every
  // failed / denied / fraudulent MFA auth was tagged `info` like a routine success,
  // sinking it below the `warn` floor that MFA-fraud / auth-failure / brute-force
  // detection and dashboards key on. Lowercase-fold (robust to either casing) and
  // include `denied`.
  const resultLc = String(obj.result || "").toLowerCase();
  // The admin log's `description` is the change itself, as a small JSON blob
  // ({"status": "bypass"}). Bounded and only for administrator records.
  const _duoDesc = duoAdmin && typeof obj.description === "string"
    ? obj.description.slice(0, 120) : "";
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp * 1000) : new Date(),
    source: "duo",
    // An administrator action that weakens authentication — granting bypass,
    // deleting a user's factors, disabling an integration's 2FA — is at least
    // a warning even though nothing "failed".
    level: resultLc === "failure" || resultLc === "fraud" || resultLc === "denied" ? "warn"
      : duoAdmin && /bypass|delete|disable|deactivate|remove|reset/i.test(`${obj.action ?? ""} ${_duoDesc}`) ? "warn"
      : "info",
    category: "authentication",
    message: duoAdmin
      ? `Duo admin ${obj.action}${obj.object ? ` target=${obj.object}` : ""}${_duoDesc ? ` ${_duoDesc}` : ""}`
      : `Duo ${obj.result || ""}: ${obj.reason || ""} via ${obj.factor || ""}`,
    sourceIp: safeIp(obj.access_device?.ip),
    // On an administrator record `username` is the ADMIN who made the change;
    // the account it was made TO is `object` and belongs in the message.
    user: safeUser(obj.user?.name || obj.email || (duoAdmin ? obj.username : undefined)),
    // result is Duo's auth verdict (success/denied/fraud); event_type
    // (authentication/enrollment) is the fallback for non-auth records.
    action: obj.result || (duoAdmin ? obj.action : undefined) || obj.event_type,
    rawLine: JSON.stringify(obj), parserUsed: "duo",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 42. Zscaler (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseZscaler(obj: any): NormalizedLog | null {
  // Zscaler NSS feed JSON wrapper: {"sourcetype":"zscalernss-fw","event":{...}}.
  // The feeds share the ENVELOPE but NOT the key names inside `event`: the
  // firewall feed uses csip/cdip/csport/cdport/nwapp/rulelabel, while the WEB feed
  // uses ClientIP/serverip/url/threatname/urlcategory/status. This branch read only
  // the firewall names and returned unconditionally, so every web record — the
  // primary web-egress telemetry in most deployments — came out with no client IP,
  // no destination, no URL and no threat name, and a message that was a skeleton of
  // empty separators ("Blocked  : → : rule="). The flat branch below already reads
  // the web names correctly but was unreachable for enveloped records. Read both
  // key families here instead of guessing which feed sent the record.
  // ZPA (Private Access) is a DIFFERENT product from ZIA (the web proxy this
  // parser was written for): it brokers zero-trust access to internal
  // applications and names its fields accordingly — ClientPublicIP rather than
  // ClientIP, ApplicationSegmentName for the target, ConnectionReason for why
  // a session ended. None of those were read, so a ZPA record was stored
  // unparsed — including a policy DENIAL of access to a production database.
  if (obj.ApplicationSegmentName || obj.ConnectionReason || obj.SessionID
      || (obj.ClientPublicIP && obj.ConnectionStatus)) {
    // LSS User Activity states why a session ended or never started in
    // `InternalReason` (BRK_MT_SETUP_FAIL_REJECTED_BY_POLICY, …_NO_POLICY_FOUND);
    // `ConnectionReason` is the older spelling and is absent from that feed.
    const reason = String(obj.ConnectionReason || obj.InternalReason || "");
    const denied = /denied|deny|blocked|fail|reject|no_policy/i.test(reason);
    return {
      timestamp: obj.LogTimestamp ? vendorTime(obj.LogTimestamp) : new Date(),
      source: "zscaler-zpa",
      level: denied ? "warn" : "info",
      category: "zero_trust",
      message: [`ZPA ${obj.ConnectionStatus ?? "session"}`,
                obj.ApplicationSegmentName ? `app=${obj.ApplicationSegmentName}` : "",
                obj.Host ? `host=${obj.Host}` : "",
                obj.Policy ? `policy="${obj.Policy}"` : "",
                reason ? `reason=${reason}` : "",
                obj.ClientCountryCode ? `country=${obj.ClientCountryCode}` : ""].filter(Boolean).join(" "),
      sourceIp: safeIp(obj.ClientPublicIP ?? obj.ClientPrivateIP),
      // The server the connector opened the session to. Read, the record says
      // who reached what; unread, only who connected to the broker.
      destinationIp: safeIp(obj.ServerIP),
      port: safePort(obj.ServicePort),
      user: safeUser(obj.Username ?? obj.User),
      hostname: typeof obj.Host === "string" ? obj.Host : undefined,
      application: typeof obj.Application === "string" ? obj.Application.slice(0, 128) : undefined,
      // The reason a broker refused a session IS its verdict.
      action: denied ? "deny" : undefined,
      rawLine: JSON.stringify(obj).substring(0, 500),
      parserUsed: "zscaler-zpa",
    };
  }

  if (typeof obj.sourcetype === "string" && obj.sourcetype.startsWith("zscalernss") && obj.event && typeof obj.event === "object") {
    const e = obj.event;
    const act = e.action || e.reqaction || e.resaction || "";
    const isBlock = /block|drop|deny/i.test(act);
    // `cip` is the NSS web feed's own name for the client address — the
    // firewall feed's `csip` was read and the web feed's was not, so a blocked
    // web transaction arrived with no source address at all and could not be
    // tied to the workstation that made it.
    const src = e.cip || e.csip || e.clientip || e.ssip || e.ClientIP || e.clientpublicIP || e.clt_sip;
    const dst = e.sip || e.cdip || e.sdip || e.serverip || e.srv_dip;
    const target = e.url || e.hostname || e.dns_req || e.nwapp || e.nwsvc || "";
    // Zscaler writes the literal string "None" into a field that has no value —
    // it is the product's spelling of absent, not a name. Rendering it put the
    // word "None" exactly where a threat name goes, so every clean transaction
    // read as though something had been evaluated and named. Same reasoning for
    // the DLP fields below.
    const zsVal = (v: unknown): string => {
      const s = typeof v === "string" ? v.trim() : v === undefined || v === null ? "" : String(v);
      return /^(?:none|n\/a|na|unknown|-)$/i.test(s) ? "" : s;
    };
    return {
      timestamp: e.datetime ? vendorTime(e.datetime) : new Date(),
      source: "zscaler",
      level: isBlock ? "warn" : "info",
      category: obj.sourcetype.includes("-fw") ? "firewall"
              : obj.sourcetype.includes("-dns") ? "dns" : "proxy",
      // `reason` is Zscaler's own field for WHY the action was taken, and the
      // DLP pair names WHICH dictionary matched and under which engine. On a
      // blocked upload those three are the entire security content, and all
      // three were dropped — the record said only that something at a URL had
      // been blocked, with no way to tell a malware block from a policy block
      // from a customer-data exfiltration attempt.
      message: [act, target, zsVal(e.threatname), zsVal(e.urlcategory),
                src ? `${src}${e.csport ? ":" + e.csport : ""}` : "",
                dst ? `→ ${dst}${e.cdport || e.sdport ? ":" + (e.cdport || e.sdport) : ""}` : "",
                e.status ? `status=${e.status}` : "",
                zsVal(e.reason) ? `reason=${zsVal(e.reason)}` : "",
                zsVal(e.dlpdict) ? `dlp=${zsVal(e.dlpdict)}` : "",
                zsVal(e.dlpeng) ? `dlpengine=${zsVal(e.dlpeng)}` : "",
                zsVal(e.filetype) ? `filetype=${zsVal(e.filetype)}` : "",
                e.rulelabel ? `rule=${e.rulelabel}` : ""].filter(Boolean).join(" ").trim(),
      sourceIp: safeIp(src),
      destinationIp: safeIp(dst),
      port: safePort(e.cdport || e.sdport),
      protocol: safeProto(e.proto),
      user: safeUser(e.user || e.login || e.deviceowner),
      action: act || undefined,
      rawLine: JSON.stringify(obj), parserUsed: "zscaler",
    };
  }
  // Zscaler logs always have ClientIP (client public IP) — use that as the primary discriminator
  // Plus at least one Zscaler-exclusive field to avoid matching Elasticsearch/other logs
  if (!obj.ClientIP) return null;
  if (!obj.url && !obj.action && !obj.company && !obj.hostname && !obj.threatname &&
      !obj.cloudname && !obj.deviceowner && !obj.login) return null;
  return {
    timestamp: obj.datetime ? vendorTime(obj.datetime) : new Date(),
    source: "zscaler", level: obj.action === "Blocked" || obj.action === "blocked" ? "warn" : "info",
    category: /web|url|ssl/i.test(obj.event || "") ? "proxy" : "cloud",
    message: `${obj.action || ""} ${obj.url || obj.hostname || ""} ${obj.threatname || ""}`,
    sourceIp: safeIp(obj.ClientIP || obj.clientpublicIP), user: safeUser(obj.login || obj.user),
    action: obj.action, rawLine: JSON.stringify(obj), parserUsed: "zscaler",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 42b. HAProxy access log (default "httplog" format)
//      haproxy[pid]: client_ip:port [date] frontend backend/server Tq/Tw/Tc/Tr/Tt status bytes ...
// ══════════════════════════════════════════════════════════════════════════════
export function parseHAProxy(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bhaproxy\b/i.test(line)) return null;
  // HTTP (default `httplog`) shape: '<client>:<port> [<date>] <front> <back/server> <Tq>/.../<Tt> <status> <bytes> ...'
  let m = line.match(/haproxy(?:\[\d+\])?:\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+\S+\s+(\d{3})\s+(\d+|-)/);
  if (m) {
    const [, clientIp, clientPort, ts, frontend, backendServer, status] = m;
    const code = Number(status);
    const request = line.match(/"([A-Z]+\s+[^"]+)"/)?.[1];
    return {
      timestamp: vendorTime(extractTimestamp(line)),
      source: "haproxy",
      level: code >= 500 ? "error" : code >= 400 ? "warn" : "info",
      category: "web",
      message: request ? `${request} → ${status}` : `HAProxy ${frontend} ${backendServer} ${status}`,
      sourceIp: safeIp(clientIp),
      // The number after the client address is the client's ephemeral port,
      // not the port that was reached; it is kept as a field.
      fields: { sourcePort: clientPort },
      application: backendServer,
      // The quoted request's method is the action; fall back to the
      // status class when the request was truncated (<BADREQ>).
      action: request?.split(/\s+/)[0]
        ?? (Number.isFinite(code) ? (code >= 400 ? "denied" : "allowed") : undefined),
      rawLine: line,
      parserUsed: "haproxy",
    };
  }
  // TCP (`tcplog`) shape: '<client>:<port> [<date>] <front> <back/server> <Tw>/<Tc>/<Tt> <bytes> -- <conns> <queue>'
  // No HTTP status code, no request.
  m = line.match(/haproxy(?:\[\d+\])?:\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+\S+\s+(\d+|-)\s+--/);
  if (m) {
    const [, clientIp, clientPort, , frontend, backendServer] = m;
    return {
      timestamp: vendorTime(extractTimestamp(line)),
      source: "haproxy",
      level: "info",
      category: "network",
      message: `HAProxy TCP ${frontend} ${backendServer}`,
      sourceIp: safeIp(clientIp),
      // The number after the client address is the client's ephemeral port,
      // not the port that was reached; it is kept as a field.
      fields: { sourcePort: clientPort },
      application: backendServer,
      protocol: "tcp",
      rawLine: line,
      parserUsed: "haproxy",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 42c. Kubernetes / container pod log line
//      ISO_TIMESTAMP stdout|stderr (F|P) message
//      F = full single-line, P = partial (truncated by k8s).
// ══════════════════════════════════════════════════════════════════════════════
export function parseK8sPodLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(stdout|stderr)\s+(F|P)\s+(.*)/);
  if (!m) return null;
  const [, ts, stream, , msg] = m;
  return {
    timestamp: vendorTime(ts),
    source: "k8s-pod",
    level: stream === "stderr" || /error|fail|panic|fatal/i.test(msg) ? "error" : "info",
    category: "container",
    message: msg,
    sourceIp: safeIp(extractIPs(msg)[0]),
    rawLine: line,
    parserUsed: "k8s-pod",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 42d. Go klog (kubelet, kube-proxy, controller-manager, etcd, etc.)
//      Format: `<sev><MMDD> HH:MM:SS.ffffff <tid> <file.go>:<line>] <msg>`
//      sev letter: I=info, W=warn, E=error, F=fatal.
//      Common when shipping container logs raw — previously fell to raw.
// ══════════════════════════════════════════════════════════════════════════════
export function parseKlog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^([IWEF])(\d{2})(\d{2})\s+(\d{2}:\d{2}:\d{2}\.\d+)\s+(\d+)\s+(\S+\.go):(\d+)\]\s+(.*)/);
  if (!m) return null;
  const [, sev, mm, dd, time, , file, , msg] = m;
  const level: "error" | "warn" | "info" | "debug" =
    sev === "F" || sev === "E" ? "error" : sev === "W" ? "warn" : "info";
  // klog omits the year, so it gets the same yearless inference as RFC-3164 —
  // assuming the current year stamped any already-passed date months into the
  // future, which is not a triage nuisance but a sorting and retention defect.
  const [khh, kmi, kss] = String(time).split(":");
  let ts = new Date(_yearlessUtcMs(
    Number(mm) - 1, Number(dd), Number(khh), Number(kmi), Math.trunc(Number(kss)) || 0, 0, 0,
  ));
  if (!Number.isFinite(ts.getTime())) ts = new Date();
  const ipFromMsg = extractIPs(msg)[0];
  // The API server's RBAC denials arrive through klog, and every column they
  // need was empty: `User "system:serviceaccount:payments:default" cannot watch
  // resource "secrets" in API group "" at the cluster scope … is forbidden`
  // produced no user, no verdict and no target, so a service account being
  // refused the secret store read as an ordinary container log line. These are
  // read from klog's own fixed phrasing, not inferred from free text.
  const rbacUser = msg.match(/\bUser\s+"([^"]{1,200})"/)?.[1]
    ?? msg.match(/\bserviceaccount:([\w.-]+:[\w.-]+)/)?.[1];
  const rbacVerb = msg.match(/\bcannot\s+(\w+)\s+resource\b/)?.[1];
  const rbacResource = msg.match(/\bcannot\s+\w+\s+resource\s+"([^"]{1,120})"/)?.[1];
  const rbacNamespace = msg.match(/\bin\s+the\s+namespace\s+"([^"]{1,120})"/)?.[1];
  const forbidden = /\bis\s+forbidden\b|\bcannot\s+\w+\s+resource\b|\bUnauthorized\b/.test(msg);
  return {
    timestamp: ts,
    source: file.replace(/\.go$/, ""),
    level: forbidden && level === "info" ? "warn" : level,
    category: forbidden ? "authorization" : "container",
    message: msg.substring(0, 500),
    user: safeUser(rbacUser),
    sourceIp: safeIp(ipFromMsg),
    // `forbidden` is the API server's own word for the decision it made — this
    // is a reported verdict, not one this parser infers.
    action: forbidden ? "deny" : undefined,
    fields: (rbacUser || rbacResource || forbidden) ? {
      ...(rbacResource ? { targetObject: rbacResource.slice(0, 120) } : {}),
      ...(rbacVerb ? { operation: rbacVerb.slice(0, 32) } : {}),
      ...(rbacNamespace ? { namespace: rbacNamespace.slice(0, 120) } : {}),
      ...(forbidden ? { outcome: "failure" } : {}),
    } : undefined,
    rawLine: line,
    parserUsed: "klog",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 43. Squid Proxy
// ══════════════════════════════════════════════════════════════════════════════

export function parseSquidLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // 1679900000.123 12345 10.0.0.1 TCP_MISS/200 54321 GET http://example.com - DIRECT/93.184.216.34
  // Field 8 of the native format is rfc931 — the username, supplied by ident
  // or, far more commonly, by proxy authentication. It was never captured, so
  // every authenticated request through the proxy was anonymous and a denied
  // CONNECT to a paste site named the workstation but not the person. Squid
  // writes "-" when there is none, which safeUser already refuses.
  const m = line.match(/^(\d+\.\d+)\s+\d+\s+(\S+)\s+(\w+)\/(\d+)\s+(\d+)\s+(\w+)\s+(\S+)(?:\s+(\S+))?/);
  if (!m) return null;
  // The hierarchy field ('HIER_DIRECT/93.184.216.34') names the server the
  // request was forwarded to; CONNECT URLs ('host:443') carry the port.
  const hierIp = line.match(/\b(?:HIER_)?[A-Z_]+\/((?:\d{1,3}\.){3}\d{1,3})(?:\s|$)/)?.[1];
  const urlPort = m[7].match(/:(\d{1,5})(?:\/|$)/)?.[1];
  return {
    timestamp: vendorTime(parseFloat(m[1]) * 1000), source: "squid",
    level: parseInt(m[4]) >= 400 ? "warn" : "info", category: "proxy",
    message: `${m[6]} ${m[7]} ${m[3]}/${m[4]}`, sourceIp: safeIp(m[2]),
    user: safeUser(m[8]),
    destinationIp: safeIp(hierIp),
    port: safePort(urlPort),
    // `action` was the HTTP METHOD (GET/CONNECT). The method is not a verdict —
    // it made an allowed request read as action="GET" and, worse, left a BLOCKED
    // one indistinguishable from an allowed one on the field a rule keys on.
    // Squid states the verdict in the result code: TCP_DENIED, *_DENIED_*,
    // TCP_MISS_ABORTED and the 4xx/5xx status carry it.
    protocol: "http",
    action: /DENIED|DENY/i.test(m[3]) || parseInt(m[4], 10) === 403 || parseInt(m[4], 10) === 407
      ? "block"
      : parseInt(m[4], 10) >= 400 ? "failed" : "allow",
    rawLine: line, parserUsed: "squid",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 44-45. Office 365 / Proofpoint (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseOffice365(obj: any): NormalizedLog | null {
  // `Operation` and `UserId` alone are not Microsoft markers — an Entrust nShield
  // HSM key-operation record carries `Operation`, and was rendered as an Office
  // 365 audit event with the HSM's key id and module dropped. Every genuine
  // Unified Audit Log record carries the workload or the envelope fields the
  // schema mandates (CreationTime, RecordType, Id, OrganizationId, UserKey,
  // UserType, ResultStatus), so require that context alongside.
  if (!obj.Workload
      && !((obj.Operation || obj.UserId)
           && (obj.RecordType !== undefined || obj.CreationTime || obj.OrganizationId
               || obj.UserKey || obj.UserType !== undefined || obj.ResultStatus
               || obj.ClientIP || obj.AppId))) return null;
  // SharePoint/OneDrive file audit has a dedicated parser that reads the SITE,
  // the FILE and the external recipient. This generic Unified-Audit parser sits
  // ~44,000 lines earlier in source order, so it claimed every one of those
  // records and parseSharePointAudit was structurally unreachable: an
  // AnonymousLinkCreated kept only the actor and the operation name — the file
  // that was exposed and the guest it was shared with were both discarded — and
  // it was emitted at level info in category "authentication" (SharePoint is in
  // this parser's authentication branch), so the clearest exfiltration signal
  // the tenant produces did not surface as a data-access alert at all.
  if ((obj.Workload === "SharePoint" || obj.Workload === "OneDrive") && obj.ObjectId) {
    const sp = parseSharePointAudit(obj);
    if (sp) return sp;
  }
  return {
    timestamp: obj.CreationTime ? vendorTime(obj.CreationTime) : new Date(),
    source: `o365-${(obj.Workload || "").toLowerCase()}`,
    // Same blind spot in the severity read: only the NESTED shape was inspected,
    // so a flat Purview BlockAccess filed at "info".
    level: obj.ResultStatus === "Failed" ? "warn"
      : (Array.isArray(obj.PolicyDetails) && obj.PolicyDetails.some((pd: any) =>
          (Array.isArray(pd?.Rules) ? pd.Rules : []).some((r: any) =>
            Array.isArray(r?.Actions) && r.Actions.some((a: any) => /block|remove|reject|quarantin/i.test(String(a))))))
        ? "warn"
      : (/block|remove|reject|quarantin/i.test(
          Array.isArray(obj.Actions) ? obj.Actions.join(",") : String(obj.Actions ?? ""))
         || /^(high|critical)$/i.test(String(obj.Severity ?? "")))
        ? "warn" : "info",
    category: /Exchange|SecurityCompliance/.test(obj.Workload || "") ? "email" :
              /AzureActiveDirectory|SharePoint/.test(obj.Workload || "") ? "authentication" : "cloud",
    // A DlpRuleMatch's payload is entirely inside PolicyDetails: which policy fired,
    // which rule, what sensitive information was found and how much of it, and what
    // the service did about it. Emitting only "DlpRuleMatch by user" discarded all
    // of it, so a BlockAccess on 42 SSNs leaving for a personal mailbox was
    // indistinguishable from any other audit entry. ExchangeMetaData names the
    // external recipient — the exfiltration destination.
    message: (() => {
      const base = `${obj.Operation || ""} by ${obj.UserId || "unknown"}`;
      const pol = Array.isArray(obj.PolicyDetails) ? obj.PolicyDetails : [];
      const bits: string[] = [];
      // `Parameters[]` is WHAT THE OPERATION DID, and it was dropped whole. A
      // New-InboxRule record rendered as "New-InboxRule by jdoe@example.com" —
      // a rule was created, and nothing about what it does. The parameters on
      // this very record are `DeleteMessage=True` and
      // `SubjectContainsWords=invoice;payment`: a mailbox rule that silently
      // deletes anything mentioning invoices or payments, which is the
      // textbook business-email-compromise persistence step. ForwardTo,
      // RedirectTo and ForwardAsAttachmentTo — the exfiltration destinations —
      // live in the same array. Without it the record cannot be triaged at
      // all, and no rule keyed on the rule's behaviour can match.
      if (Array.isArray(obj.Parameters)) {
        for (const p of obj.Parameters.slice(0, 8)) {
          if (p?.Name === undefined) continue;
          const v = p?.Value === undefined || p.Value === null ? "" : String(p.Value).slice(0, 120);
          bits.push(v ? `${p.Name}=${v}` : String(p.Name));
        }
      }
      // A sign-in record's substance is WHY it failed and WHAT client made it:
      // `LogonError` (InvalidUserNameOrPassword) and the UserAgent inside
      // ExtendedProperties. "UserLoginFailed by x" said neither, so a password
      // spray from a scripting client read the same as one mistyped password.
      if (typeof obj.LogonError === "string" && obj.LogonError) bits.push(`error=${obj.LogonError.slice(0, 80)}`);
      if (Array.isArray(obj.ExtendedProperties)) {
        const ua = obj.ExtendedProperties.find((e: any) => e?.Name === "UserAgent")?.Value;
        if (typeof ua === "string" && ua) bits.push(`ua="${ua.slice(0, 160).replace(/"/g, "'")}"`);
      }
      // Purview's own DLP audit feed uses a FLAT shape — PolicyName / RuleName /
      // SensitiveInfoType / Severity / Actions at the top level, with no
      // PolicyDetails array. The nested-only reader returned early on it, so a
      // High-severity BlockAccess on ABA routing numbers headed to a personal
      // gmail address rendered as "DlpRuleMatch by kbrooks@example.com" — the
      // exact loss the nested branch below exists to prevent, just via the
      // other spelling.
      if (!pol.length) {
        if (obj.PolicyName) bits.push(`policy=${obj.PolicyName}`);
        if (obj.RuleName) bits.push(`rule=${obj.RuleName}`);
        if (obj.Severity) bits.push(`sev=${obj.Severity}`);
        if (Array.isArray(obj.Actions) && obj.Actions.length) bits.push(`dlpAction=${obj.Actions.join(",")}`);
        else if (typeof obj.Actions === "string") bits.push(`dlpAction=${obj.Actions}`);
        if (obj.SensitiveInfoType) bits.push(`sit=${obj.SensitiveInfoType}`);
        const fmd = obj.ExchangeMetaData;
        if (fmd?.From) bits.push(`from=${fmd.From}`);
        if (Array.isArray(fmd?.To) && fmd.To.length) bits.push(`to=${fmd.To.slice(0, 5).join(",")}`);
        if (fmd?.Subject) bits.push(`subj="${fmd.Subject}"`);
        return bits.length ? [base, ...bits].join(" ").substring(0, 600) : base;
      }
      for (const pd of pol.slice(0, 3)) {
        if (pd?.PolicyName) bits.push(`policy=${pd.PolicyName}`);
        for (const rule of (Array.isArray(pd?.Rules) ? pd.Rules.slice(0, 3) : [])) {
          if (rule?.RuleName) bits.push(`rule=${rule.RuleName}`);
          if (rule?.Severity) bits.push(`sev=${rule.Severity}`);
          if (Array.isArray(rule?.Actions) && rule.Actions.length) bits.push(`dlpAction=${rule.Actions.join(",")}`);
          for (const si of (Array.isArray(rule?.ConditionsMatched?.SensitiveInformation)
                              ? rule.ConditionsMatched.SensitiveInformation.slice(0, 3) : [])) {
            if (si?.SensitiveInformationTypeName) {
              bits.push(`sit=${si.SensitiveInformationTypeName}${si.Count != null ? `(${si.Count})` : ""}`);
            }
          }
        }
      }
      const md = obj.ExchangeMetaData;
      if (md?.From) bits.push(`from=${md.From}`);
      if (Array.isArray(md?.To) && md.To.length) bits.push(`to=${md.To.slice(0, 5).join(",")}`);
      if (md?.Subject) bits.push(`subj="${md.Subject}"`);
      return [base, ...bits].join(" ").substring(0, 600);
    })(),
    // EOP/Defender email records carry the connecting MTA in SenderIp.
    // Exchange and SharePoint write the client as `address:port`
    // ("203.0.113.7:51234", "[2001:db8::1]:51234"). With the port attached it is
    // not an address, so the record had no source at all — on the workload
    // where a mailbox forwarding rule set from abroad is the thing to catch.
    sourceIp: safeIp(String(obj.ClientIP || obj.ActorIpAddress || obj.ClientIPAddress || obj.SenderIp || "")
      .replace(/^\[([0-9a-fA-F:]+)\](?::\d+)?$/, "$1").replace(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/, "$1")),
    user: safeUser(obj.UserId || obj.UserKey || obj.MailboxOwnerUPN || obj.Actor?.[0]?.ID),
    // WHO WAS ADDED. The Management Activity API states a membership change's
    // subject in `Members[].UPN` — a UPN by the field's own name — and on a
    // `MemberAdded` the corpus holds `contractor-x@vendor.example` and
    // `external.partner@othertenant.example`: outside parties joining a Teams
    // channel, which is the finding. `UserId` is the admin who added them, so
    // both principals are on the record and only the actor reached a column.
    // `Members` is an array because an operation may add several; the first is
    // taken, as the rest of this parser takes `Actor?.[0]`.
    ...(targetPrincipal(obj.Members?.[0]?.UPN)
      ? { fields: { targetUser: targetPrincipal(obj.Members[0].UPN)! } } : {}),
    // Prefer the explicit verdict/action fields (EOP DeliveryAction, DLP
    // Actions[]) and fall back to the audit Operation itself.
    // `ResultStatus` is the Unified Audit Log's verdict for EVERY Microsoft 365
    // workload — Exchange, SharePoint, Teams, Entra, Purview — and it was being
    // ignored, so a FAILED file download, a failed mailbox access and a failed
    // sign-in each reported the operation name, identical to the ones that
    // succeeded. Prefer an explicit verdict field, then the failure, then the
    // operation.
    action: obj.DeliveryAction
      || (Array.isArray(obj.Actions) ? obj.Actions[0] : undefined)
      || (/^(Failed|Failure|PartiallySucceeded)$/i.test(String(obj.ResultStatus ?? "")) ? "fail" : undefined)
      || obj.Operation,
    rawLine: JSON.stringify(obj), parserUsed: "office365",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft 365 Message Trace (Exchange Online)
//   - REST API JSON: SenderAddress, RecipientAddress, Subject, Status, FromIP, Received
//   - Graph API JSON: senderAddress, recipientAddress, subject, status, senderIP, receivedDateTime
//   - Enhanced CSV export: client_ip, client_hostname, server_ip, source_context, connector_id
//   - PowerShell Get-MessageTraceV2 export (CSV/JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseMessageTrace(obj: any): NormalizedLog | null {
  // Detect MessageTrace JSON (REST API or Graph API format)
  const sender = obj.SenderAddress || obj.senderAddress || obj.sender_address;
  const recipient = obj.RecipientAddress || obj.recipientAddress || obj.recipient_address;
  const subject = obj.Subject || obj.subject;
  const status = obj.Status || obj.status || obj.DeliveryStatus || obj.delivery_status;
  const fromIp = obj.FromIP || obj.fromIP || obj.SenderIP || obj.senderIP || obj.client_ip || obj.ClientIP;
  const received = obj.Received || obj.receivedDateTime || obj.received || obj.EndDate || obj.end_date;
  const messageTraceId = obj.MessageTraceId || obj.messageTraceId || obj.message_trace_id;
  const messageId = obj.MessageId || obj.messageId || obj.message_id || obj.InternetMessageId;
  const size = obj.Size || obj.size || obj.TotalBytes;
  const organization = obj.Organization || obj.organization || obj.TenantId || obj.tenant_id;
  const toIp = obj.ToIP || obj.toIP || obj.server_ip;

  // Must have at least sender+recipient or messageTraceId to be a message trace
  if (!sender && !recipient && !messageTraceId) return null;
  // Distinguish from generic O365 audit logs
  if (obj.Workload || obj.Operation) return null;
  // An EOP THREAT record (ThreatName + a delivery verdict) carries a security
  // verdict this parser cannot see — a quarantined Phish rendered here as a
  // plain info-level message trace with no threat, no action. Defer to
  // parseEOPAlert, which reads the threat fields.
  if (obj.ThreatName && (obj.DeliveryAction || obj.LatestDeliveryLocation)) return null;
  // Abnormal Security's Threat Log carries its OWN vocabulary — `abxMessageId`
  // ("abx" is Abnormal's own prefix), `attackType`, `attackStrategy`,
  // `remediationStatus` — and this gate accepts any record with a sender or a
  // recipient, so a Billing Account Update Fraud that Abnormal had already
  // auto-remediated was reported as a plain Office 365 message trace at `info`,
  // with the attack type, the impersonated party, the sender address and the
  // remediation all discarded. Same reasoning, and same placement, as the EOP
  // and Mimecast defers above and below.
  if (obj.abxMessageId !== undefined || obj.attackType !== undefined
      || obj.attackStrategy !== undefined || obj.remediationStatus !== undefined) return null;
  // Mimecast logs use lowercase camelCase fields and have a 'route' field — defer to Mimecast parser
  if (obj.route !== undefined && !messageTraceId && !obj.Status && !obj.MessageTraceId) return null;

  // Determine severity from delivery status
  const statusLower = (status || "").toLowerCase();
  const isFailed = /fail|quarantine|filter|spam|malware|phish|reject|expire|drop/i.test(statusLower);
  const isDeferred = /defer|pending|expand/i.test(statusLower);
  const isDelivered = /deliver|resolve|none/i.test(statusLower) || statusLower === "delivered";
  const level: "error" | "warn" | "info" = isFailed ? "error" : isDeferred ? "warn" : "info";

  // Build descriptive message
  const parts: string[] = [];
  if (status) parts.push(`[${status}]`);
  if (sender) parts.push(`from: ${sender}`);
  if (recipient) parts.push(`to: ${recipient}`);
  if (subject) parts.push(`subj: "${subject}"`);
  if (size) parts.push(`size: ${size}`);
  if (fromIp) parts.push(`ip: ${fromIp}`);

  return {
    timestamp: received ? vendorTime(received) : new Date(),
    source: "o365-messagetrace",
    level,
    category: isFailed ? "email_threat" : "email",
    message: parts.join(" ") || `MessageTrace ${messageTraceId || ""}`,
    sourceIp: safeIp(fromIp),
    destinationIp: safeIp(toIp),
    user: safeUser(sender),
    hostname: organization,
    application: "Exchange Online",
    rawLine: JSON.stringify(obj),
    parserUsed: "messagetrace",
  };
}

// MessageTrace CSV export line parser (Enhanced summary / Extended report)
// Fields: Organization,MessageId,Received,SenderAddress,RecipientAddress,Subject,Status,ToIP,FromIP,Size,...
export function parseMessageTraceCSV(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Must have email-like fields and comma separation
  if (!line.includes("@") || line.split(",").length < 6) return null;
  // A BSD-syslog-framed line (amavis, postfix) can carry an '@' and six commas,
  // and the column sniffer then stuffed half the line into `user`. Real trace
  // CSV rows never start with a syslog timestamp.
  // …and the same line arrives with a `<PRI>` and a relay header in front of it
  // once a forwarder is in the path, which anchoring at position 0 missed. A
  // trace CSV row never carries a syslog frame at all, so decline either form.
  if (/^(?:<\d{1,3}>)?(?:\w{3}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2}\s)/.test(line)) return null;
  if (/^<\d{1,3}>/.test(line)) return null;
  // Skip header row
  if (/^Organization,MessageId|^"Organization","MessageId"|^SenderAddress,RecipientAddress/i.test(line)) return null;
  // On-premises Exchange message tracking (MSGTRK) is a DIFFERENT, positional
  // 25-column schema, and this parser's guard — an '@', six commas and a
  // Deliver/Fail-ish token — swallowed it whole. Its column heuristic then took
  // the FIRST field containing '@', which in MSGTRK is column 10, the RFC-5322
  // message-id: the user pivot became a Message-ID string and the real sender was
  // never stored at all. parseExchange reads that schema positionally; decline it.
  if (_isMsgtrkRow(line)) return null;

  const fields = line.split(",").map(f => f.replace(/^"|"$/g, ""));
  // Try to detect column layout
  // Standard: Organization,MessageId,Received,SenderAddress,RecipientAddress,Subject,Status,ToIP,FromIP,Size
  // Alt: SenderAddress,RecipientAddress,Received,Status,Subject,MessageId,FromIP

  let sender: string | undefined, recipient: string | undefined, received: string | undefined;
  let status: string | undefined;

  // Find email fields by pattern. The cloud export's MessageId column is an
  // RFC-5322 <id@host>: it carries an '@' but names nobody, and taking it as
  // the first address made the Message-ID the user pivot and the real sender
  // the "recipient" — the same defect the MSGTRK guard above describes for the
  // on-premises schema. Skip it. Remember which columns were claimed so the
  // subject can be read from its position rather than guessed.
  const claimed = new Set<number>();
  const ips: string[] = [];
  let recipientIdx = -1, statusIdx = -1;
  for (let i = 0; i < Math.min(fields.length, 15); i++) {
    const f = fields[i];
    if (/^<[^<>]*@[^<>]*>$/.test(f)) { claimed.add(i); continue; }
    if (f.includes("@") && !sender) { sender = f; claimed.add(i); continue; }
    if (f.includes("@") && sender && !recipient) { recipient = f; recipientIdx = i; claimed.add(i); continue; }
    if (/^\d{4}[-/]\d{2}[-/]\d{2}|^\w{3},\s+\d{1,2}\s+\w{3}/.test(f) && !received) { received = f; claimed.add(i); continue; }
    if (/^Deliver|^Fail|^Quarantin|^Filter|^Spam|^Pending|^Expand|^Resolve|^None/i.test(f) && !status) { status = f; statusIdx = i; claimed.add(i); continue; }
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(f)) { ips.push(f); claimed.add(i); continue; }
  }
  // The standard export lists ToIP before FromIP, so "the first IP" was the
  // receiving server. FromIP is the last IP column in both layouts.
  const fromIp = ips.length ? ips[ips.length - 1] : undefined;
  // `subject` was declared and never assigned, so no trace row ever carried
  // one. Subject follows RecipientAddress in the standard export and Status in
  // the alternate layout; take the first of those that is a free-text column.
  const subjectAfter = (i: number): string | undefined => {
    const j = i + 1;
    if (i < 0 || j >= fields.length || claimed.has(j)) return undefined;
    const f = fields[j].trim();
    return f && !/^\d+$/.test(f) ? f : undefined;
  };
  const subject = subjectAfter(recipientIdx) ?? subjectAfter(statusIdx);

  if (!sender && !recipient) return null;
  // …and a real trace row always carries a RECEIVED timestamp column. Without
  // that requirement the guard was "has an @, six commas, and a Deliver/Fail-ish
  // word somewhere", which an amavis line satisfies once a syslog sub-dispatch
  // has handed over the message BODY — by then the frame this parser declines
  // above is gone, so the frame test cannot help. The body carries
  // "{DiscardedInbound,Quarantined}", two addresses and plenty of commas, and
  // an amavis virus quarantine was filed as an Exchange message-trace row.
  if (!received) return null;

  const isFailed = /fail|quarantine|filter|spam|malware|phish/i.test(status || "");

  return {
    timestamp: received ? vendorTime(received) : new Date(),
    source: "o365-messagetrace",
    level: isFailed ? "error" : "info",
    category: isFailed ? "email_threat" : "email",
    message: `[${status || "unknown"}] from: ${sender || "?"} to: ${recipient || "?"}${subject ? ` subj: "${subject}"` : ""}`,
    sourceIp: safeIp(fromIp),
    user: safeUser(sender),
    application: "Exchange Online",
    rawLine: line,
    parserUsed: "messagetrace-csv",
  };
}

export function parseProofpoint(obj: any): NormalizedLog | null {
  if (!obj.spamScore && !obj.phishScore && !obj.threatsInfoMap) return null;
  // malwareScore was never read, so a message TAP blocked as MALWARE (score 100)
  // was leveled `info` — below the floor threat alerting keys on — while a spammy
  // newsletter at spam=60 was warn. threatsInfoMap names the classification
  // directly and was also ignored.
  const ppMalware = Number(obj.malwareScore ?? 0);
  const ppThreats = Array.isArray(obj.threatsInfoMap) ? obj.threatsInfoMap : [];
  const ppClassifications = ppThreats.map((t: any) => String(t?.classification ?? "")).filter(Boolean);
  const ppBlocked = ppMalware > 50 || ppClassifications.some((c: string) => /malware|phish|impostor/i.test(c));
  const isThret = ppBlocked || (obj.spamScore || 0) > 50 || (obj.phishScore || 0) > 50;
  return {
    timestamp: obj.messageTime ? vendorTime(obj.messageTime) : new Date(),
    source: "proofpoint", level: ppBlocked ? "error" : isThret ? "warn" : "info",
    category: "email",
    // recipient is an ARRAY. Surfacing only element 0 hid every other addressee of
    // a malicious message, so the blast radius of a phishing wave was invisible.
    message: [obj.subject || "", `from ${obj.sender || ""}`,
              Array.isArray(obj.recipient) && obj.recipient.length
                ? `to ${obj.recipient.slice(0, 10).join(",")}${obj.recipient.length > 10 ? ` +${obj.recipient.length - 10}` : ""}`
                : "",
              ppClassifications.length ? `threat=${ppClassifications.join(",")}` : "",
              ppThreats.map((t: any) => t?.threat).filter(Boolean).length
                ? `indicator=${ppThreats.map((t: any) => t?.threat).filter(Boolean).slice(0, 3).join(",")}` : "",
              `malware=${ppMalware}`, `spam=${obj.spamScore ?? 0}`, `phish=${obj.phishScore ?? 0}`,
              obj.quarantineFolder ? `quarantine=${obj.quarantineFolder}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.senderIP),
    action: ppBlocked ? "block" : undefined,
    user: safeUser(obj.recipient?.[0]),
    rawLine: JSON.stringify(obj), parserUsed: "proofpoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 46. Oracle Database Audit
// ══════════════════════════════════════════════════════════════════════════════

export function parseOracleAudit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Oracle alert.log record: '<ISO ts>\nORA-00600: internal error code, ...'
  const ora = line.match(/\b(ORA-\d{4,5}):\s*([^\n]*)/);
  if (ora && !/ACTION\s*:\s*\[|SESSIONID/.test(line)) {
    const tsM = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[.\d]*(?:Z|[+-]\d{2}:?\d{2})?)/);
    return {
      timestamp: tsM ? vendorTime(tsM[1]) : new Date(),
      source: "oracle",
      level: "error",
      category: "database",
      message: `${ora[1]}: ${ora[2]}`.substring(0, 400),
      action: "error",
      rawLine: line, parserUsed: "oracle",
    };
  }
  if (!/ACTION\s*:\s*\[|SESSIONID/.test(line)) return null;
  // Two real record shapes share this parser. The SYS audit file quotes with
  // apostrophes and names its fields in words (ACTION :[7] 'CONNECT',
  // DATABASE USER:[1] '/', STATUS:[1] '0'). The STANDARD audit trail written
  // to the OS or syslog (AUDIT_TRAIL=OS, AUDIT_SYSLOG_LEVEL) quotes with double
  // quotes and uses the AUD$ column names: USERID, ACTION as its numeric code
  // (100 = LOGON), RETURNCODE, OS$USERID. Only the first was read, so on a
  // standard-audit record nothing matched: no user, the action was whatever a
  // generic key=value pass made of `ACTION:[3]` — the literal string "[3" —
  // and a failed logon (RETURNCODE 1017) was an info line with no outcome.
  const oraField = (name: string) => line.match(new RegExp(`${name}\\s*:\\s*\\[\\d+\\]\\s*(?:'([^']*)'|"([^"]*)")`))?.slice(1).find((v) => v !== undefined);
  const oraActionRaw = oraField("ACTION");
  const action = oraActionRaw && /^\d+$/.test(oraActionRaw) ? (ORACLE_AUDIT_ACTIONS[oraActionRaw] ?? `ACTION ${oraActionRaw}`) : oraActionRaw;
  // STATUS is the Oracle return code: 0 is success, anything else is the ORA error
  // that stopped the operation (1017 = invalid username/password). It was never
  // read, so a FAILED SYSDBA logon — the highest-privilege account in the database
  // — was byte-identical to a successful one: same level, same action, same
  // message. Brute-force and privileged-logon-failure content had nothing to match.
  const oraStatusRaw = oraField("STATUS") ?? oraField("RETURNCODE");
  const oraStatus = oraStatusRaw && /^\d+$/.test(oraStatusRaw) ? oraStatusRaw : undefined;
  const oraFailed = !!oraStatus && oraStatus !== "0";
  const oraPriv = oraField("PRIVILEGE") || undefined;
  const oraClientUser = oraField("CLIENT USER") || oraField("OS\\$USERID") || undefined;
  // `DATABASE USER:[1] '/'` is not an account: it is how the SYS audit file
  // records OS authentication (`sqlplus / as sysdba`). The person is the OS
  // account in CLIENT USER.
  const oraDbUser = oraField("DATABASE USER") || oraField("USERID");
  const user = (oraDbUser && oraDbUser !== "/" ? oraDbUser : undefined) || oraClientUser;
  // The client's address is inside COMMENT$TEXT as a TNS descriptor; the first
  // IP on the line is otherwise whatever happens to come first.
  const oraClientIp = line.match(/\(HOST=([0-9a-fA-F.:]+)\)/)?.[1];
  const oraHost = oraField("USERHOST") || undefined;
  return {
    timestamp: new Date(), source: "oracle",
    level: oraFailed ? "warn"
      : /DROP|ALTER|GRANT|REVOKE|DELETE/.test(action || "") ? "warn" : "info",
    category: "database",
    message: [action || line,
              oraPriv ? `privilege=${oraPriv}` : "",
              oraClientUser ? `osUser=${oraClientUser}` : "",
              oraStatus ? `status=${oraStatus}` : "",
              oraFailed ? `FAILED ORA-${oraStatus!.padStart(5, "0")}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    action: oraFailed ? "deny" : action?.toLowerCase(),
    hostname: oraHost,
    sourceIp: safeIp(oraClientIp) ?? safeIp(extractIPs(line)[0]), rawLine: line, parserUsed: "oracle",
  };
}

// AUD$.ACTION# codes of the standard audit trail (AUDIT_ACTIONS view) that
// matter to detection: sessions, accounts, privileges and destructive DDL. A
// code not listed is reported as "ACTION <n>" rather than guessed at.
const ORACLE_AUDIT_ACTIONS: Record<string, string> = {
  "100": "LOGON", "101": "LOGOFF", "102": "LOGOFF BY CLEANUP",
  "51": "CREATE USER", "43": "ALTER USER", "53": "DROP USER",
  "52": "CREATE ROLE", "54": "DROP ROLE", "114": "GRANT ROLE", "115": "REVOKE ROLE",
  "108": "SYSTEM GRANT", "109": "SYSTEM REVOKE", "17": "GRANT OBJECT", "18": "REVOKE OBJECT",
  "1": "CREATE TABLE", "12": "DROP TABLE", "15": "ALTER TABLE", "85": "TRUNCATE TABLE",
  "2": "INSERT", "3": "SELECT", "6": "UPDATE", "7": "DELETE",
  "49": "ALTER SYSTEM", "35": "ALTER DATABASE", "104": "SYSTEM AUDIT", "105": "SYSTEM NOAUDIT",
};

// ══════════════════════════════════════════════════════════════════════════════
// 47. Microsoft SQL Server Audit
// ══════════════════════════════════════════════════════════════════════════════

export function parseMSSQLAudit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // 'AUDIT_' alone matches Oracle (AUDIT_TRAIL) and PG (pgaudit AUDIT:),
  // so require a MSSQL-distinctive cue. 'Login failed' is MSSQL-specific
  // wording; action_id is the MSSQL audit column; explicit sqlserver /
  // mssql token is unambiguous.
  // SQL Server ERRORLOG format: '<date> <time.ff> Server|Logon|spidNN  <message>'
  const errlog = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{2,3})\s+(Server|Logon|Backup|spid\d+)\s+(.*)/);
  if (errlog) {
    const body = errlog[3].trim();
    const isFailure = /Login failed|error|denied|fail/i.test(body);
    return {
      timestamp: vendorTime(errlog[1]), source: "mssql",
      level: isFailure ? "warn" : "info",
      category: "database", message: body.substring(0, 400),
      sourceIp: safeIp(extractIPs(body)[0]),
      user: safeUser(body.match(/user\s+'([^']+)'/i)?.[1]),
      rawLine: line, parserUsed: "mssql",
    };
  }
  // "Login failed" is NOT MSSQL-specific wording — Pulse Connect Secure / Ivanti
  // writes "Login failed using auth server LDAP-Auth", and this parser claimed it,
  // so a VPN authentication failure was recorded as a SQL Server event with the
  // username dropped. MSSQL's own phrasing is "Login failed for user '<name>'".
  // Require that, or an unambiguous product token.
  // …and the guard stopped one character short of the phrasing it names. SQL
  // Server always QUOTES the login — `Login failed for user 'sa'.` — while
  // Citrix NetScaler writes `Login failed for user jrivera. Reason: Invalid
  // credentials.` with no quotes. The prefix alone therefore still claimed an
  // ADC authentication failure as a SQL Server event, filed under `database`,
  // with the username captured as `jrivera.` — the sentence's full stop welded
  // on, a value that joins to no account anywhere. Require the opening quote.
  if (!/Login failed for user\s+'/i.test(line) && !/\baction_id\b/.test(line)
      && !/\b(?:sqlserver|mssql|MS SQL)\b/i.test(line)) {
    return null;
  }
  return {
    timestamp: new Date(), source: "mssql",
    level: /Login failed|error|denied/i.test(line) ? "warn" : "info",
    category: "database", message: line, sourceIp: safeIp(extractIPs(line)[0]),
    user: safeUser(line.match(/user\s+'([^']+)'/i)?.[1] || line.match(/login\s+name\s*=\s*'?(\S+)/i)?.[1]),
    rawLine: line, parserUsed: "mssql",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 48. MongoDB Audit (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseMongoDB(obj: any): NormalizedLog | null {
  // Accept TWO Mongo log shapes:
  //  1. Audit: obj.atype + obj.param.ns
  //  2. 4.4+ structured server log: obj.t.$date + obj.s + obj.c + obj.msg
  //     (the canonical JSON server log format shipped since 4.4)
  const isAudit = !!(obj.atype || obj.param?.ns);
  const isStructured = !!(obj.t?.$date && typeof obj.s === "string" && typeof obj.c === "string" && typeof obj.msg === "string");
  if (!isAudit && !isStructured) return null;
  if (isStructured) {
    const sev = obj.s; // F=fatal, E=error, W=warning, I=info, D=debug
    const level = sev === "F" || sev === "E" ? "error" : sev === "W" ? "warn" : sev === "D" ? "debug" : "info";
    // attr.remote is the canonical "ip:port" client tuple on ACCESS/NETWORK
    // records; attr.client carries the same shape on command records.
    const remoteStr = typeof obj.attr?.remote === "string" ? obj.attr.remote : undefined;
    const clientIp = (typeof obj.attr?.client === "string" ? obj.attr.client.split(":")[0] : undefined)
      || remoteStr?.split(":")[0]
      || obj.attr?.remote?.host || obj.attr?.remoteHost;
    // mongod logs an authentication FAILURE at severity "I" — its severities
    // grade log verbosity, not security, and virtually everything the server
    // says is "I". So a password-spray against the admin database produced a
    // stream of records that carried no action, no outcome and no reason: the
    // failure was stated only inside `msg`, as prose. A failed authentication
    // is one of the few events where allow/deny genuinely IS the outcome, so
    // naming it here is reading the record, not inventing a verdict.
    const authFailed = obj.c === "ACCESS"
      && (/^Authentication failed/i.test(obj.msg) || /^Failed to authenticate/i.test(obj.msg)
          || typeof obj.attr?.error === "string");
    const authOk = obj.c === "ACCESS" && /^Successfully authenticated/i.test(obj.msg);
    return {
      timestamp: vendorTime(obj.t.$date),
      source: "mongodb",
      // Raised above the server's own "I" deliberately, and only for a failed
      // authentication: at info it was indistinguishable from a successful one,
      // which is the single comparison a brute-force rule has to make.
      level: authFailed ? worstLevel(level, "warn") : level,
      category: obj.c === "ACCESS" || obj.c === "AUDIT" ? "authentication" : "database",
      // `attr` carries the reason, the mechanism and the database the principal
      // authenticated against; the message was `msg` alone, so "Authentication
      // failed" was the whole record.
      message: [obj.msg,
                typeof obj.attr?.principalName === "string" ? `user=${obj.attr.principalName}` : "",
                typeof obj.attr?.authenticationDatabase === "string" ? `db=${obj.attr.authenticationDatabase}` : "",
                typeof obj.attr?.mechanism === "string" ? `mech=${obj.attr.mechanism}` : "",
                typeof obj.attr?.error === "string" ? `error=${obj.attr.error.slice(0, 200)}` : "",
                // THE PEER, which for a NETWORK record is the entire content of the
                // event. `connection accepted` with `attr.remote` was composed as
                // the two words alone, so `msg` said a connection had been accepted
                // and did not say from where — and a rule asking whether a database
                // is answering the open internet has nothing to read. The address
                // reached `sourceIp` and the SQL column, which a regex on `message`
                // cannot see. Measured: a mongod connection from 203.0.113.9 raised
                // nothing anywhere in the library.
                remoteStr ? `remote=${remoteStr}` : ""]
               .filter(Boolean).join(" "),
      sourceIp: safeIp(clientIp),
      // `remote` is the CLIENT's address and ephemeral port. The port column
      // is the destination port, which this record does not state.
      ...(remoteStr?.split(":")[1] ? { fields: { sourcePort: String(remoteStr.split(":")[1]).slice(0, 5) } } : {}),
      user: safeUser(obj.attr?.user || obj.attr?.principalName),
      action: authFailed ? "deny" : authOk ? "allow" : undefined,
      fields: authFailed ? { outcome: "failure" } : authOk ? { outcome: "success" } : undefined,
      rawLine: JSON.stringify(obj), parserUsed: "mongodb",
    };
  }
  return {
    timestamp: obj.ts?.$date ? vendorTime(obj.ts.$date) : new Date(),
    source: "mongodb", level: obj.result !== 0 ? "warn" : "info",
    category: obj.atype === "authenticate" || obj.atype === "authCheck" ? "authentication" : "database",
    // On a FAILED authenticate, users[] is empty — the login did not succeed, so no
    // user was established — and the ATTEMPTED principal is in param.user. Reading
    // only users[0] meant two different sprayed usernames produced identical events,
    // so password-spray detection could not distinguish or count them.
    message: [obj.atype || "",
              obj.param?.ns ? `on ${obj.param.ns}` : "",
              obj.param?.user ? `user=${obj.param.user}` : "",
              obj.param?.db ? `db=${obj.param.db}` : "",
              obj.param?.mechanism ? `mech=${obj.param.mechanism}` : "",
              obj.result !== undefined && obj.result !== 0 ? `FAILED result=${obj.result}` : ""]
             .filter(Boolean).join(" "),
    sourceIp: safeIp(obj.remote?.ip || obj.local?.ip),
    port: safePort(obj.remote?.port),
    action: obj.result !== undefined && obj.result !== 0 ? "deny" : "allow",
    user: safeUser(obj.users?.[0]?.user || obj.param?.user),
    rawLine: JSON.stringify(obj), parserUsed: "mongodb",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 49. NetFlow v5/v9 / IPFIX (text export format)
// ══════════════════════════════════════════════════════════════════════════════

export function parseNetFlow(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // nfdump default: Date flow start Duration Proto Src:Port -> Dst:Port Packets Bytes
  let m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*)\s+(\S+)\s+(TCP|UDP|ICMP|GRE|ESP)\s+(\S+)\s+->\s+(\S+)\s+(\d+)\s+(\d+)/i);
  if (m) {
    const [srcIp] = m[4].split(":");
    const [dstIp, dstPort] = m[5].split(":");
    return {
      timestamp: vendorTime(m[1]), source: "netflow",
      level: "info", category: "flow",
      message: `${m[3]} ${m[4]} → ${m[5]} ${m[6]} pkts ${m[7]} bytes`,
      sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp),
      port: safePort(dstPort), protocol: safeProto(m[3].toLowerCase()),
      rawLine: line, parserUsed: "netflow",
    };
  }
  // Alternate order: Date Src:Port -> Dst:Port Proto Packets Bytes [duration|flags]
  m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*)\s+(\S+)\s+->\s+(\S+)\s+(TCP|UDP|ICMP|GRE|ESP)(?:\s+(\d+)\s+(\d+))?/i);
  if (m) {
    const [srcIp, srcPort] = m[2].split(":");
    const [dstIp, dstPort] = m[3].split(":");
    return {
      timestamp: vendorTime(m[1]), source: "netflow",
      level: "info", category: "flow",
      message: `${m[4]} ${m[2]} → ${m[3]}${m[5] ? ` ${m[5]} pkts ${m[6]} bytes` : ""}`,
      sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp),
      port: safePort(dstPort) ?? safePort(srcPort),
      protocol: safeProto(m[4].toLowerCase()),
      rawLine: line, parserUsed: "netflow",
    };
  }
  return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// 51. Windows Sysmon (System Monitor — critical for threat detection)
//     XML events via WinCollect/NXLog/syslog, or text EventID format
// ══════════════════════════════════════════════════════════════════════════════

/** Registry locations Windows executes from at logon or boot. A write here is
 *  persistence; a write anywhere else in the hive usually is not. */
export const AUTORUN_KEY = new RegExp([
  "CurrentVersion\\\\+Run(?:Once)?(?:Ex)?\\\\",
  "CurrentVersion\\\\+(?:Explorer\\\\+)?Shell\\s?Folders",
  "Winlogon\\\\+(?:Shell|Userinit)",
  "CurrentVersion\\\\+Image File Execution Options\\\\",
  "Policies\\\\+Explorer\\\\+Run\\\\",
].join("|"), "i");

export const SYSMON_EVENTS: Record<string, { category: string; level: "error" | "warn" | "info" }> = {
  "1": { category: "process", level: "info" },         // Process creation
  "2": { category: "process", level: "info" },         // File creation time changed
  "3": { category: "network", level: "info" },         // Network connection
  "4": { category: "process", level: "info" },         // Sysmon service state changed
  "5": { category: "process", level: "info" },         // Process terminated
  "6": { category: "persistence", level: "warn" },     // Driver loaded
  "7": { category: "execution", level: "info" },       // Image loaded (DLL)
  "8": { category: "process", level: "warn" },         // CreateRemoteThread
  "9": { category: "process", level: "info" },         // RawAccessRead
  "10": { category: "credential_access", level: "warn" }, // ProcessAccess (LSASS)
  "11": { category: "persistence", level: "info" },    // FileCreate
  "12": { category: "persistence", level: "info" },    // RegistryEvent (create/delete)
  "13": { category: "persistence", level: "info" },    // RegistryEvent (value set)
  "14": { category: "persistence", level: "info" },    // RegistryEvent (rename)
  "15": { category: "defense_evasion", level: "info" },// FileCreateStreamHash (ADS)
  "17": { category: "execution", level: "info" },      // PipeEvent (create)
  "18": { category: "execution", level: "info" },      // PipeEvent (connect)
  "19": { category: "persistence", level: "warn" },    // WmiEvent (filter)
  "20": { category: "persistence", level: "warn" },    // WmiEvent (consumer)
  "21": { category: "persistence", level: "warn" },    // WmiEvent (binding)
  "22": { category: "network", level: "info" },        // DNSEvent (query)
  "23": { category: "defense_evasion", level: "info" },// FileDelete (archived)
  "24": { category: "defense_evasion", level: "info" },// ClipboardChange
  "25": { category: "defense_evasion", level: "warn" },// ProcessTampering
  "26": { category: "defense_evasion", level: "info" },// FileDeleteDetected
  "255": { category: "error", level: "error" },        // Sysmon error
};

export function parseSysmon(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Sysmon arrives in two shapes:
  //  1. Native XML export — `<Data Name="Image">C:\path\binary.exe</Data>`
  //  2. Plain-text WEF/EVTX export — `Process Create: ... Image: C:\path\binary.exe`
  // Earlier code matched both via a loose `Image[:\s]*(?:<[^>]*>)?([^<\r\n]+)`
  // — but for the XML form the `(?:<[^>]*>)?` group only matched a literal `<`
  // and the XML attribute is `Image">value` (no leading `<`). So the capture
  // included `">` as a prefix on every extracted value.
  // Two-pass: try XML-specific extractors first, then fall back to the
  // text-form regex which the previous code was implicitly targeting.
  const isSysmon = /Sysmon|Microsoft-Windows-Sysmon/i.test(line)
    || /Process Create:|Process Tampering|Network connection:|FileCreate|RegistryEvent|DriverLoad|ImageLoad/i.test(line);
  if (!isSysmon) return null;

  // Generic helper — checks XML form `<Data Name="key">VAL</Data>` first,
  // falls back to text `key: VAL` (terminated by newline or another Data tag).
  const xField = (key: string): string | undefined => {
    const xml = new RegExp(`<Data\\s+Name=["']${key}["']>([^<]*)<\\/Data>`, "i").exec(line);
    // `<Data>` content is XML text: `cmd /c "a" && b` is on the wire as
    // `cmd /c &quot;a&quot; &amp;&amp; b`. The Windows Security parser in pack01
    // has decoded this since its own IOC-fragment fix; Sysmon — the source that
    // carries the command line on EVERY process-create — did not, so the string
    // that 1412 of the 1440 shipped rule conditions are matched against still
    // read `&quot;`/`&amp;`. No LOLBin, encoded-PowerShell or chained-command
    // rule can match that. (`([^<]*)` is unaffected: an escaped `<` is `&lt;`,
    // so the capture is complete before decoding, not truncated by it.)
    if (xml) return decodeXmlEntities(xml[1]);
    // Terminator: the NEXT `Key:` token (word + colon + whitespace), not any bare
    // word. The old lookahead `\s+\w+[:\s]` accepted a plain word followed by a
    // SPACE as a field boundary, so `CommandLine: sc.exe stop WinDefend` was cut
    // at " stop " and the extracted command became just "sc.exe" — every rule
    // matching the service-stop text could then never fire. (`powershell.exe
    // Set-MpPreference …` survived only because hyphens and `$` are not \w — the
    // bug hit exactly the plain-word commands and spared the exotic ones.) Text-
    // form Sysmon keys are always `Word:` + space, so require the colon.
    const txt = new RegExp(`\\b${key}[:\\s]+([^<\\r\\n]+?)(?=\\s+\\w+:\\s|$)`, "i").exec(line);
    if (txt) return txt[1].trim();
    return undefined;
  };

  const eventId = line.match(/<EventID>(\d+)<\/EventID>/)?.[1] || line.match(/EventID[:\s]*(\d+)/)?.[1];
  const image   = xField("Image");
  const cmdLine = xField("CommandLine");
  const srcIp   = xField("SourceIp");
  const dstIp   = xField("DestinationIp");
  const dstPortRaw = xField("DestinationPort");
  // Event 3's other end and the peer's name: the JSON Sysmon record lands
  // SourcePort and DestinationHostname (both ExNorm ingest keys); the XML/text
  // line emitted neither, so `where source.port = …` saw only one shape.
  const srcPortRaw = xField("SourcePort");
  const dstHostRaw = xField("DestinationHostname");
  const user    = xField("User");
  const hash    = line.match(/(?:SHA256|MD5|SHA1|IMPHASH)[=:]\s*([A-Fa-f0-9]+)/)?.[1];
  // NXLog emits `Hostname` where the EVTX XML uses `Computer`; accept both so an
  // NXLog-shipped estate does not arrive with a null host (a grouping entity).
  const computer = xField("Computer") || line.match(/<Computer>([^<]+)<\/Computer>/)?.[1] || xField("Hostname");
  const time    = line.match(/SystemTime[='"]*([^'"<]+)/)?.[1]
                ?? xField("UtcTime");

  const evt = SYSMON_EVENTS[eventId || ""] || { category: "sysmon", level: "info" as const };

  // Per-EventID action name — canonical Sysmon operation, gives detection
  // rules a structured pivot (action=process_create vs message LIKE scans).
  const SYSMON_ACTION: Record<string, string> = {
    "1": "process_create",         "2": "file_time_change",
    "3": "network_connection",     "5": "process_terminate",
    "6": "driver_load",            "7": "image_load",
    "8": "remote_thread_create",   "10": "process_access",
    "11": "file_create",           "12": "registry_create_delete",
    "13": "registry_value_set",    "14": "registry_rename",
    "15": "file_stream_create",    "17": "pipe_create",
    "18": "pipe_connect",          "19": "wmi_filter",
    "20": "wmi_consumer",          "21": "wmi_binding",
    "22": "dns_query",             "23": "file_delete_archived",
    "24": "clipboard_change",      "25": "process_tampering",
    "26": "file_delete",
  };

  // ── Events whose SUBJECT is not the command line ──────────────────────────
  //
  // `cmdLine || image` is right for process creation and wrong for everything
  // else. A Sysmon registry event (EventID 12/13/14) has no CommandLine, so the
  // message fell back to the image and read, in full:
  //
  //     C:\Windows\System32\reg.exe
  //
  // The subject was in TargetObject — HKLM\...\CurrentVersion\Run\Updater, an
  // autorun key — and the value being written was in Details
  // (C:\ProgramData\updater.exe). Both were dropped, so "Registry Run Key
  // Persistence" and "Windows Registry Run Key Persistence" could not fire on
  // any Sysmon registry event, and an analyst reading the alert saw only that
  // reg.exe had run.
  //
  // The same applies to DNS queries (22), pipe events (17/18) and file creates
  // (11): the object acted upon is the detection, and only the actor was kept.
  const targetObject = xField("TargetObject");
  const regDetails   = xField("Details");
  const queryName    = xField("QueryName");
  const pipeName     = xField("PipeName");
  const targetFile   = xField("TargetFilename");
  // …and the same argument reaches two events that pass missed.
  //
  // EventID 7 (ImageLoad): the loaded MODULE is the subject. `ImageLoaded`,
  // `Signed` and the module's hash all reached nothing, so an unsigned
  // C:\Users\Public\evil.dll loaded into lsass.exe rendered, in full, as
  // "C:\Windows\System32\lsass.exe" — the actor, which is a signed Microsoft
  // binary doing nothing unusual. That is the textbook credential-theft shape
  // and no message-keyed rule could see it.
  const imageLoaded  = xField("ImageLoaded");
  const signedFlag   = xField("Signed");
  const isUnsigned   = /^false$/i.test(String(signedFlag ?? ""));
  // EventID 3 (NetworkConnect): the PEER is the subject. The destination
  // reached the typed columns and never the message — and 1412 of the 1440
  // shipped rule conditions read `message`, so no rule could see where a
  // Sysmon-observed connection actually went.
  const proto        = xField("Protocol");
  const netPeer      = eventId === "3" && dstIp
    ? `dst=${dstIp}${dstPortRaw ? `:${dstPortRaw}` : ""}${proto ? ` proto=${String(proto).toLowerCase()}` : ""}`
    : "";
  let eventType      = xField("EventType");
  // Sysmon forwarded as PLAIN TEXT carries the verb in the phrase rather than in
  // an EventType field — "Registry value set:" versus "Registry value queried:".
  // Only the XML/key-value form was read, so for text-forwarded Sysmon both
  // events reduced to the same message (`svchost.exe target=…\CurrentVersion\Run`)
  // and NOTHING downstream could tell reading the Run key from writing it. The
  // Run-key rule's own exclusion list — `reg query`, Get-ItemProperty — worked
  // only because those verbs survive inside a command line.
  if (!eventType) {
    const verb = /\b(Registry value (?:set|queried|deleted)|Registry object (?:added|deleted|renamed)|Registry key (?:created|deleted|renamed))\b/i.exec(line);
    if (verb) eventType = verb[1];
  }
  // Ordered so the verb precedes the object, which is how the shipped registry
  // rules are written ("registry value set … Run") and how it reads to a human.
  const subjectParts = [
    eventType ? `${eventType}` : "",
    targetObject ? `target=${targetObject}` : "",
    regDetails ? `details=${regDetails}` : "",
    queryName ? `query=${queryName}` : "",
    pipeName ? `pipe=${pipeName}` : "",
    targetFile ? `file=${targetFile}` : "",
    imageLoaded ? `loaded=${imageLoaded}` : "",
    imageLoaded && signedFlag ? `signed=${String(signedFlag).toLowerCase()}` : "",
    netPeer,
  ].filter(Boolean).join(" ");
  // Command line still wins when present — process creation is unchanged. The
  // object is appended after the image for the events that have one, so nothing
  // that matched the old image-only message stops matching.
  // `ParentImage` was never extracted at all — not into the message, not into a
  // column, not into a field. On a process-create record the parent IS the
  // finding: "explorer.exe spawned invoice_scan.exe out of Downloads" and "a
  // build agent spawned it" are the same child and different events, and every
  // process-chain rule is written on the pair. The NXLog/JSON shape of the very
  // same Sysmon event carries it as `parent=` and in `fields.parentProcess`;
  // native EVTX/XML — the canonical Sysmon format — carried it nowhere, so a
  // parent-process query returned the JSON-shipped hosts and silently omitted
  // every host forwarding Windows' own event XML.
  //
  // Appended, never substituted: the command line still leads, so nothing that
  // matched the old message stops matching.
  const parentImage = xField("ParentImage");
  const sysmonMessage = [
    cmdLine
      || (subjectParts ? `${image ? `${image} ` : ""}${subjectParts}` : "")
      || image
      || `Sysmon EventID ${eventId ?? "?"}`,
    parentImage ? `parent=${parentImage}` : "",
  ].filter(Boolean).join(" ");

  return {
    timestamp: time ? vendorTime(time) : new Date(),
    source: "sysmon",
    // The table grades an ImageLoad `info` and a registry value set `info`,
    // which is right for the ordinary case and wrong for the two the record
    // itself distinguishes. An UNSIGNED module loaded into a process, and a
    // write to an autorun location, are the conditions the JSON sibling of this
    // very parser already grades `warn` — same product, same event, two shapes.
    // Only raise, never lower: the table still wins wherever it is stricter.
    level: (isUnsigned && eventId === "7")
        || (/^1[234]$/.test(String(eventId)) && AUTORUN_KEY.test(String(targetObject ?? "")))
      ? (evt.level === "error" ? "error" : "warn")
      : evt.level,
    category: evt.category,
    message: sysmonMessage.slice(0, 800),
    // When the only IP on the line is the DestinationIp field, the old
    // extractIPs fallback copied it into sourceIp too — the victim's outbound
    // C2 address showed up as the "attacker" IP.
    sourceIp: safeIp(srcIp || (dstIp ? undefined : extractIPs(line)[0])),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPortRaw),
    // `<Data Name='Protocol'>tcp</Data>` sits on every EventID 3 record and
    // reached no column, so a Sysmon-observed connection had a destination and
    // a port and no transport.
    protocol: safeProto(proto),
    user, hostname: computer,
    // Image path is the canonical pivot for process events
    // (application="C:\\Windows\\System32\\cmd.exe").
    application: image,
    action: eventId ? (SYSMON_ACTION[eventId] || `sysmon_event_${eventId}`) : undefined,
    // Hash extracted from the Sysmon Hashes field already — surface it as
    // an IOC so detection rules and threat-intel enrichment can pivot on it.
    iocs: hash ? [`${hash.length === 64 ? "sha256" : hash.length === 40 ? "sha1" : "md5"}:${hash.toLowerCase()}`] : undefined,
    // …and this shape emitted NO fields at all, while its JSON sibling emits
    // eventId / processName / commandLine / parentProcess. Same product, same
    // event, two shapes, and a filter on processName saw only one of them.
    fields: (eventId || image || cmdLine || parentImage || imageLoaded || targetObject || srcPortRaw || dstHostRaw) ? {
      ...(eventId ? { eventId: Number(eventId) } : {}),
      // `sourcePort`, the spelling the other parsers already use for this concept
      // (parser-universe holds one spelling per concept); an ExNorm ingest key.
      ...(srcPortRaw && /^\d{1,5}$/.test(srcPortRaw) ? { sourcePort: Number(srcPortRaw) } : {}),
      ...(dstHostRaw && dstHostRaw !== "-" ? { DestinationHostname: String(dstHostRaw).slice(0, 253) } : {}),
      ...(image ? { processName: String(image).slice(0, 500) } : {}),
      ...(cmdLine ? { commandLine: String(cmdLine).slice(0, 500) } : {}),
      ...(parentImage ? { parentProcess: String(parentImage).slice(0, 500) } : {}),
      // The object acted upon, as a column: the loaded module on an ImageLoad,
      // the key on a registry event. Both were message-only at best.
      ...(imageLoaded || targetObject
        ? { targetObject: String(imageLoaded || targetObject).slice(0, 300) } : {}),
      ...(imageLoaded && signedFlag ? { moduleSigned: String(signedFlag).toLowerCase() } : {}),
    } : undefined,
    rawLine: line, parserUsed: "sysmon",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-P0. Network printer / MFP device syslog (HP/Xerox/Lexmark/Ricoh/Canon)
//   "<134>... mfp-fl4-02 HP: mfp-fl4-02: DEVICE ERROR: 49.4c02 SERVICE ERROR -
//    firmware update from 10.44.2.117 failed integrity check"
// ══════════════════════════════════════════════════════════════════════════════
export function parsePrinterDevice(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const stripped = line.replace(/^<\d{1,3}>/, "");
  if (!/\b(?:HP|Xerox|Lexmark|Ricoh|Canon|Brother|Kyocera|Konica|MFP|LaserJet)\b/.test(stripped)) return null;
  if (!/DEVICE ERROR|SERVICE ERROR|firmware|toner|jam|maintenance|supplies|SNMP|cartridge/i.test(stripped)) return null;
  // Firmware-integrity failure on a network device is a supply-chain / tamper
  // signal, not routine info — an MFP is a foothold, and its firmware channel
  // is exactly where a persistent implant lands.
  const firmware = /firmware.*(?:fail|integrity|reject|mismatch|unsigned)/i.test(stripped);
  const err = /DEVICE ERROR|SERVICE ERROR|error/i.test(stripped);
  const src = stripped.match(/from\s+(\d{1,3}(?:\.\d{1,3}){3})/)?.[1];
  const bsdTs = stripped.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  // The BSD-syslog envelope handler may strip the header and re-dispatch just
  // the payload ("HP: mfp-fl4-02: DEVICE ERROR ..."), so read the device name
  // from the BSD prefix when present, else from the "<vendor>: <host>:" tag.
  const host = stripped.match(/^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)/)?.[1]
    ?? stripped.match(/^(?:HP|Xerox|Lexmark|Ricoh|Canon|Brother|Kyocera|Konica):\s+([\w.-]+):/)?.[1];
  const body = stripped.replace(/^(?:\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+/, "");
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "printer",
    level: firmware ? "error" : err ? "warn" : "info",
    category: "device",
    message: body.substring(0, 400),
    sourceIp: safeIp(src),
    hostname: host,
    action: firmware ? "fail" : undefined,
    rawLine: line,
    parserUsed: "printer",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-P1. CUPS printing service (cupsd access/error log via syslog)
//   "cupsd[812]: REQUEST localhost - amcguire "POST /admin/ HTTP/1.1" 401 - CUPS-Add-Modify-Printer"
// ══════════════════════════════════════════════════════════════════════════════
export function parseCups(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcupsd?\[\d+\]:/.test(line) && !/\bcups(?:d)?:/.test(line)) return null;
  const httpCode = line.match(/"\s*(\d{3})\s+-/)?.[1] ?? line.match(/HTTP\/1\.[01]"\s+(\d{3})/)?.[1];
  const user = line.match(/\bREQUEST\s+\S+\s+\S+\s+([^\s"]+)/)?.[1];
  const op = line.match(/\b(CUPS-[\w-]+|Print-Job|Create-Job|Cancel-Job|Set-Printer-Attributes)\b/)?.[1];
  const denied = httpCode === "401" || httpCode === "403";
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "cups",
    level: denied ? "warn" : /\bE\b\]|error/i.test(line) ? "warn" : "info",
    category: "printing",
    message: `CUPS ${op ?? "request"}${httpCode ? ` (${httpCode})` : ""}${user && user !== "-" ? ` by ${user}` : ""}`.substring(0, 400),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    user: user && user !== "-" ? safeUser(user) : undefined,
    action: denied ? "deny" : op ? "modify" : undefined,
    rawLine: line,
    parserUsed: "cups",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-P2. SNMP trap receiver (snmptrapd)
//   "snmptrapd[1201]: ... UDP: [10.44.9.71]:161->[10.44.0.10]:162 ...
//    snmpTrapOID.0 = OID: IF-MIB::linkDown ..."
// ══════════════════════════════════════════════════════════════════════════════
export function parseSnmpTrap(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/snmptrapd\[\d+\]:/.test(line) && !/snmpTrapOID/.test(line)) return null;
  const trapOid = line.match(/snmpTrapOID\.0\s*=\s*OID:\s*(\S+)/)?.[1]
    ?? line.match(/=\s*OID:\s*([\w:-]+::(?:linkDown|linkUp|coldStart|warmStart|authenticationFailure|\w+))/)?.[1];
  const agent = line.match(/UDP:\s*\[([0-9a-fA-F.:]+)\]/)?.[1];
  const trapName = trapOid?.split("::").pop();
  const bad = /linkDown|authenticationFailure|coldStart|risingAlarm|nsNotifyShutdown/i.test(trapOid ?? "");
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "snmp-trap",
    level: bad ? "warn" : "info",
    category: "network",
    message: `SNMP trap ${trapName ?? trapOid ?? "notification"}${agent ? ` from ${agent}` : ""}`.substring(0, 400),
    sourceIp: safeIp(agent),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    action: bad ? "alert" : undefined,
    rawLine: line,
    parserUsed: "snmp-trap",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-P3. Physical access control (generic badge-reader syslog kv)
//   "accesscontrol: event_type=ACCESS_DENIED door="..." card_id=... holder="..." reason="..."
// ══════════════════════════════════════════════════════════════════════════════
export function parseBadgeAccess(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:accesscontrol|access_control|door_controller|badge)\b/i.test(line)) return null;
  if (!/\bevent_type=|\bdoor=|\bcard_id=/i.test(line)) return null;
  const evt = line.match(/\bevent_type="?([^"\s]+)"?/i)?.[1];
  const door = line.match(/\bdoor="([^"]+)"/i)?.[1] ?? line.match(/\bdoor=([^\s,]+)/i)?.[1];
  const holder = line.match(/\bholder="([^"]+)"/i)?.[1] ?? line.match(/\bcardholder="?([^",]+)"?/i)?.[1];
  const cardId = line.match(/\bcard_id=(\w+)/i)?.[1];
  const reason = line.match(/\breason="([^"]+)"/i)?.[1];
  const denied = /DENIED|REJECT|FORCED|HELD|TAILGATE|DURESS/i.test(evt ?? "");
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "access-control",
    level: /DURESS|FORCED|TAILGATE/i.test(evt ?? "") ? "error" : denied ? "warn" : "info",
    category: "physical_security",
    message: `${evt ?? "access event"}${door ? ` door="${door}"` : ""}${holder ? ` holder="${holder}"` : ""}${reason ? ` reason="${reason}"` : ""}${cardId ? ` card=${cardId}` : ""}`.substring(0, 400),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    user: safeUser(holder),
    action: denied ? "deny" : /GRANTED|ADMIT/i.test(evt ?? "") ? "allow" : undefined,
    rawLine: line,
    parserUsed: "access-control",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-P4. BACnet building-automation (BMS gateway syslog)
//   "bacnet: [COV] device=201 object=analog-value,7 property=present-value
//    old_value=68.0 new_value=95.0 source=10.44.30.201 ..."
// ══════════════════════════════════════════════════════════════════════════════
export function parseBacnet(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bbacnet\b/i.test(line)) return null;
  const obj = line.match(/\bobject=([\w-]+,\d+)/i)?.[1];
  const prop = line.match(/\bproperty=([\w-]+)/i)?.[1];
  const oldV = line.match(/\bold_value=([\d.-]+)/i)?.[1];
  const newV = line.match(/\bnew_value=([\d.-]+)/i)?.[1];
  const src = line.match(/\bsource=([0-9a-fA-F.:]+)/i)?.[1];
  const desc = line.match(/\bdescription="([^"]+)"/i)?.[1];
  // A present-value write to a setpoint (a change of value) is an OT-relevant
  // control action — the BMS equivalent of a Modbus register write.
  const isWrite = /present-value|priority-array|out-of-service|relinquish/i.test(prop ?? "") && newV !== undefined;
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "bacnet",
    level: isWrite ? "warn" : "info",
    category: "ot_security",
    message: `BACnet ${prop ?? "event"} ${obj ?? ""}${oldV !== undefined ? ` ${oldV}->${newV}` : ""}${desc ? ` (${desc})` : ""}`.substring(0, 400),
    sourceIp: safeIp(src),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    action: isWrite ? "modify" : undefined,
    rawLine: line,
    parserUsed: "bacnet",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-P5. NUT / upsmon (UPS monitoring)
//   "upsmon[812]: UPS ups-datacenter-01@localhost on battery power, runtime 480 ..."
// ══════════════════════════════════════════════════════════════════════════════
export function parseNutUps(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bups(?:mon|d|sched)\[\d+\]:/.test(line) && !/\bNUT\b/.test(line)) return null;
  const ups = line.match(/\bUPS\s+(\S+@\S+)/)?.[1];
  const onBattery = /on battery/i.test(line);
  const lowBattery = /low battery|battery.*critical|shutting down/i.test(line);
  const commLost = /communications? lost|not responding|data stale/i.test(line);
  const runtime = line.match(/runtime\s+(\d+)/i)?.[1];
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "nut-ups",
    level: lowBattery || commLost ? "error" : onBattery ? "warn" : "info",
    category: "infrastructure",
    message: `UPS ${ups ?? ""}: ${onBattery ? "on battery" : lowBattery ? "LOW BATTERY" : commLost ? "comms lost" : "status"}${runtime ? ` runtime=${runtime}s` : ""}`.substring(0, 400),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    application: ups,
    action: onBattery || lowBattery ? "alert" : undefined,
    rawLine: line,
    parserUsed: "nut-ups",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-P6. Mosquitto MQTT broker
//   "New client connected from 10.80.4.19:51820 as plc-controller-04 (p2, c1, k60, u'scada_svc')."
// ══════════════════════════════════════════════════════════════════════════════
export function parseMqttBroker(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bmosquitto\b/i.test(line)
      && !/\bNew client connected from\b/.test(line)
      && !/\bclient .+ (?:disconnected|already connected)\b/.test(line)
      && !/Subscribed to topic\b/.test(line)) return null;
  const src = line.match(/from\s+([0-9a-fA-F.:]+):\d+/)?.[1];
  const clientId = line.match(/\bas\s+([\w.-]+)\s+\(/)?.[1] ?? line.match(/client\s+([\w.-]+)/)?.[1];
  const mqttUser = line.match(/u'([^']+)'/)?.[1];
  const topic = line.match(/topic\s+(\S+)/)?.[1];
  const denied = /not authorised|not authorized|connection refused|bad username/i.test(line);
  return {
    timestamp: new Date(),
    source: "mqtt",
    level: denied ? "warn" : "info",
    category: "iot",
    message: `MQTT ${denied ? "DENIED " : ""}client=${clientId ?? "?"}${mqttUser ? ` user=${mqttUser}` : ""}${topic ? ` topic=${topic}` : ""}${src ? ` from ${src}` : ""}`.substring(0, 400),
    sourceIp: safeIp(src),
    user: safeUser(mqttUser),
    application: clientId,
    action: denied ? "deny" : /connected/i.test(line) ? "connect" : undefined,
    rawLine: line,
    parserUsed: "mqtt",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-0a. libvirt / QEMU daemon log
//   "2026-08-11 14:22:31.847+0000: 48213: warning : qemuDomainObjTaint:6821 :
//    Domain id=12 name='fin-sql-01' ... is tainted: custom-monitor"
// ══════════════════════════════════════════════════════════════════════════════
export function parseLibvirt(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+[+-]\d{4}):\s+\d+:\s+(error|warning|info|debug)\s*:\s+(\w+):\d+\s*:\s+(.*)$/);
  if (!m) return null;
  const domName = m[4].match(/\bname='([^']+)'/)?.[1];
  // A tainted domain means someone attached out-of-band controls (custom
  // monitor, direct QEMU args) — a hypervisor-escape / tamper indicator.
  const tainted = /is tainted/i.test(m[4]);
  return {
    timestamp: vendorTime(m[1].replace(" ", "T")),
    source: "libvirt",
    level: m[2] === "error" ? "error" : m[2] === "warning" || tainted ? "warn" : "info",
    category: "hypervisor",
    message: `libvirt ${m[3]}: ${m[4]}`.substring(0, 400),
    application: domName,
    action: tainted ? "modify" : undefined,
    rawLine: line,
    parserUsed: "libvirt",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-0b. XenServer / XCP-ng xapi audit line
//   "xapi: [ info|xcp-01|4821312 INET :::80|VM.destroy R:9f3c|audit]
//    ('trackid=...' 'LOCAL_SUPERUSER' 'root' 'ALLOWED' 'OK' 'API' 'VM.destroy' ...)"
// ══════════════════════════════════════════════════════════════════════════════
export function parseXapiAudit(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bxapi:\s+\[/.test(line) || !/\|audit\]/.test(line)) return null;
  const call = line.match(/'(?:API|HTTP)'\s+'([\w.]+)'/)?.[1] ?? line.match(/\|(\w+\.\w+)\s+R:/)?.[1];
  const user = line.match(/'LOCAL_SUPERUSER'\s+'([^']+)'|'SUBJECT'\s+'([^']+)'/)?.slice(1).find(Boolean);
  const allowed = /'ALLOWED'/.test(line);
  const denied = /'DENIED'/.test(line);
  const vmName = line.match(/\('vm'\s+'([^']+)'/)?.[1];
  const destructive = /\b(?:destroy|revert|snapshot_destroy|hard_shutdown)\b/i.test(call ?? "");
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "xcp-ng",
    level: denied || destructive ? "warn" : "info",
    category: "hypervisor",
    message: `xapi ${call ?? "call"} ${denied ? "DENIED" : allowed ? "ALLOWED" : ""}${vmName ? ` vm=${vmName}` : ""}${user ? ` by ${user}` : ""}`.substring(0, 400),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    user: safeUser(user),
    action: denied ? "fail" : destructive ? "delete" : undefined,
    rawLine: line,
    parserUsed: "xapi-audit",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-0c. oVirt / RHV engine audit log
//   "2026-08-11 14:22:31,847+02 WARN [org.ovirt...AuditLogDirector] ...
//    EVENT_ID: USER_REMOVE_VM(113), ... Message: VM X was removed by user@domain."
// ══════════════════════════════════════════════════════════════════════════════
export function parseOvirtEngine(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("org.ovirt.engine")) return null;
  const m = line.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(\d{3})([+-]\d{2})?\s+(ERROR|WARN|INFO|DEBUG)\s/);
  const eventId = line.match(/EVENT_ID:\s*(\w+)\(\d+\)/)?.[1];
  const msg = line.match(/Message:\s*(.+)$/)?.[1];
  const actor = msg?.match(/\bby\s+(\S+?)(?:@[\w-]+)?\.?$/)?.[1];
  const tsMs = m ? Date.parse(`${m[1].replace(" ", "T")}.${m[2]}${m[3] ? m[3] + ":00" : "Z"}`) : NaN;
  const destructive = /REMOVE|DELETE|DESTROY|FAILED|LOCKED/i.test(eventId ?? "");
  return {
    timestamp: isNaN(tsMs) ? new Date() : vendorTime(tsMs),
    source: "ovirt",
    level: m?.[4] === "ERROR" ? "error" : m?.[4] === "WARN" || destructive ? "warn" : "info",
    category: "virtualization",
    message: `oVirt ${eventId ?? "event"}: ${msg ?? line.slice(0, 300)}`.substring(0, 400),
    user: safeUser(actor),
    action: /REMOVE|DELETE/i.test(eventId ?? "") ? "delete" : undefined,
    rawLine: line,
    parserUsed: "ovirt",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-1a. Synology DSM connection log
//   "Connection: User [amcguire] from [10.44.2.117] via [SMB] accessed shared
//    folder [finance_backups] and deleted file [backup.vbk]."
// ══════════════════════════════════════════════════════════════════════════════
export function parseSynology(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/User \[([^\]]+)\] from \[([0-9a-fA-F.:]+)\] via \[(\w+)\]\s+(.*)$/);
  if (!m) return null;
  const body = m[4];
  const destructive = /deleted|removed|renamed/i.test(body);
  const file = body.match(/(?:file|folder) \[([^\]]+)\]\.?$/)?.[1];
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "synology",
    level: destructive ? "warn" : "info",
    category: "storage",
    message: `Synology ${m[3]}: ${m[1]} ${body}`.substring(0, 400),
    sourceIp: safeIp(m[2]),
    user: safeUser(m[1]),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    application: file,
    action: /deleted/i.test(body) ? "delete" : /renamed/i.test(body) ? "modify" : "access",
    protocol: safeProto(m[3]),
    rawLine: line,
    parserUsed: "synology",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-1b. QNAP QuLog connection log
//   "qulogd[1201]: conn log: Users: amcguire, Source IP: 10.44.2.117, ...
//    Accessed resources: path, Action: Delete"
// ══════════════════════════════════════════════════════════════════════════════
export function parseQnap(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/qulogd\[|conn log:|QNAP/i.test(line)) return null;
  const user = line.match(/\bUsers?:\s*([^,]+),/i)?.[1]?.trim();
  const srcIp = line.match(/\bSource IP:\s*([0-9a-fA-F.:]+)/i)?.[1];
  const act = line.match(/\bAction:\s*(\w+)/i)?.[1];
  const res = line.match(/\bAccessed resources?:\s*([^,]+),/i)?.[1]?.trim();
  if (!user && !act) return null;
  const destructive = /delete|remove|rename/i.test(act ?? "");
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "qnap",
    level: destructive ? "warn" : "info",
    category: "storage",
    message: `QNAP ${act ?? "access"}: ${user ?? "?"}${res ? ` on ${res}` : ""}`.substring(0, 400),
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    application: res,
    action: act?.toLowerCase(),
    rawLine: line,
    parserUsed: "qnap",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-1c. smartd disk-health reports
//   "smartd[812]: Device: /dev/sda [SAT], SMART Failure: FAILED SMART self-check..."
// ══════════════════════════════════════════════════════════════════════════════
export function parseSmartd(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/smartd\[\d+\]:\s+Device:\s+(\S+)\s+(?:\[[^\]]*\],?\s*)?(.*)$/);
  if (!m) return null;
  const body = m[2];
  const failed = /SMART Failure|FAILED|Currently unreadable|Offline uncorrectable/i.test(body);
  const warn = /prefail|Temperature.*(?:exceed|limit)|pending sector/i.test(body);
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "smartd",
    level: failed ? "error" : warn ? "warn" : "info",
    category: "storage",
    message: `smartd ${m[1]}: ${body}`.substring(0, 400),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    application: m[1],
    rawLine: line,
    parserUsed: "smartd",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-1d. ZFS event daemon (zed)
//   "zed[1201]: eid=48213 class=statechange pool='tank' vdev=... vdev_state=FAULTED"
// ══════════════════════════════════════════════════════════════════════════════
export function parseZfsZed(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/zed\[\d+\]:\s+eid=/.test(line)) return null;
  const cls = line.match(/\bclass=([\w.]+)/)?.[1];
  const pool = line.match(/\bpool='?([^'\s]+)'?/)?.[1];
  const vdevState = line.match(/\bvdev_state=(\w+)/)?.[1];
  const bad = /FAULTED|UNAVAIL|REMOVED/i.test(vdevState ?? "") || /data_corruption|checksum|io_failure/i.test(cls ?? "");
  const degraded = /DEGRADED/i.test(vdevState ?? "");
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "zfs",
    level: bad ? "error" : degraded ? "warn" : "info",
    category: "storage",
    message: `ZFS ${cls ?? "event"}${pool ? ` pool=${pool}` : ""}${vdevState ? ` vdev_state=${vdevState}` : ""}`.substring(0, 400),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    application: pool,
    rawLine: line,
    parserUsed: "zfs-zed",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51a-2. amavisd-new content-filter verdicts
//   "amavis[48213]: (48213-01) Blocked INFECTED (Trojan.X) {DiscardedInbound,
//    Quarantined}, [ip]:port [ip] <from> -> <to>, quarantine: ..."
// ══════════════════════════════════════════════════════════════════════════════
export function parseAmavis(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/amavis(?:d)?\[\d+\]:\s+\([\d-]+\)\s+(Passed|Blocked)\s+(INFECTED|SPAM(?:MY)?|BANNED|BAD-HEADER|UNCHECKED|CLEAN)\s*(?:\(([^)]+)\))?/i);
  if (!m) return null;
  const blocked = /^Blocked$/i.test(m[1]);
  const kind = m[2].toUpperCase();
  const threat = m[3];
  const from = line.match(/<([^<>]+@[^<>]+)>\s*->/)?.[1];
  const to = line.match(/->\s*<([^<>]+@[^<>]+)>/)?.[1];
  const srcIp = line.match(/\[(\d{1,3}(?:\.\d{1,3}){3})\]:\d+/)?.[1];
  const quarantined = /Quarantined|quarantine:/i.test(line);
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "amavis",
    level: kind === "INFECTED" ? "error" : blocked ? "warn" : "info",
    category: kind === "INFECTED" ? "email_threat" : "email",
    message: `amavis ${m[1]} ${kind}${threat ? ` (${threat})` : ""}${from ? ` from=${from}` : ""}${to ? ` to=${to}` : ""}${quarantined ? " quarantined" : ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(from),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    action: quarantined ? "quarantine" : blocked ? "block" : "allow",
    rawLine: line,
    parserUsed: "amavis",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51b. Snare Windows agent (tab-delimited MSWinEventLog)
//   Host\tMSWinEventLog\tCrit\tChannel\tCounter\tDate\tEventID\tSource\tUser\tSIDType\tLogType\tComputer\tCategory\t...\tBody
//   The classic Windows->syslog shipper; without this the single most common
//   forwarded 4625 fell all the way to the raw fallback.
// ══════════════════════════════════════════════════════════════════════════════
export function parseSnareWindows(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The banner follows the host with a TAB when Snare sends straight to a
  // collector, but with a SPACE behind a syslog header (`<13>Aug  9 14:22:31
  // FIN-DC-01 MSWinEventLog\t1\t…` — Snare's own syslog mode, and any relay),
  // and it OPENS the line once the dispatcher has stripped that header. Only
  // the tab form was accepted, so a forwarded 4625 kept neither its user nor
  // its failure: the generic syslog parser took it.
  const at = line.search(/(?:^|[\t ])MSWinEventLog\t/);
  if (at < 0) return null;
  // ADFS event-log forwards carry the same framing but have a dedicated parser.
  if (/Microsoft-Windows-ADFS/i.test(line)) return null;
  const head = line.slice(0, at).trim();
  const parts = line.slice(at).replace(/^[\t ]/, "").split("\t");
  const mswIdx = 0;
  if (parts.length < mswIdx + 11) return null;
  const p = (i: number) => parts[mswIdx + i]?.trim();
  const channel = p(2), dateStr = p(4), eventId = p(5), provider = p(6), logType = p(9), computer = p(10) || head.replace(/^.*\s/, "") || undefined;
  if (!/^\d+$/.test(eventId ?? "")) return null;
  const body = parts.slice(mswIdx + 12).filter(Boolean).join(" ").trim();
  // "Sun Aug 09 14:22:31 2026" — ctime with the year at the end
  const ct = dateStr?.match(/^(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})$/);
  const ctMs = ct ? Date.UTC(+ct[6], "JanFebMarAprMayJunJulAugSepOctNovDec".indexOf(ct[1]) / 3, +ct[2], +ct[3], +ct[4], +ct[5]) : NaN;
  const isFailure = /^Failure/i.test(logType ?? "") || /^(4625|4771|4776|4740|4776)$/.test(eventId!);
  // The Subject block's Account Name is usually "-" on failures; the account
  // that matters is the LAST one named on the line.
  const acctMatches = [...body.matchAll(/Account Name:\s*([^\s]+)/gi)].map(m => m[1]).filter(a => a && a !== "-");
  const user = acctMatches.length ? acctMatches[acctMatches.length - 1] : undefined;
  const srcIp = body.match(/Source Network Address:\s*([0-9a-fA-F.:]+)/i)?.[1];
  const logonType = body.match(/Logon Type:\s*(\d+)/i)?.[1];
  return {
    timestamp: isNaN(ctMs) ? new Date() : vendorTime(ctMs),
    source: "windows",
    level: /^Error/i.test(logType ?? "") ? "error" : isFailure || /^Warning/i.test(logType ?? "") ? "warn" : "info",
    category: /^Security$/i.test(channel ?? "") ? "authentication" : "endpoint",
    message: `[EventID ${eventId}] ${body || provider || channel || "Windows event"}`.substring(0, 500),
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    hostname: computer,
    action: isFailure ? "fail" : undefined,
    // The Windows LOGON TYPE was being written into `protocol`, which is the
    // network/transport column: `logon-type-3` is not a protocol by any
    // reading, it grouped with nothing, and it bypassed safeProto entirely
    // because it was assigned directly. The logon type has a column that means
    // it — `fields.logonType`, which logNormalizer's alias map routes to ECS
    // `winlog.logon_type` and which the type-3/type-10 rules read — so it moves
    // there and `protocol` goes back to being empty, which is the truth: a
    // Windows security event reports no transport.
    ...(logonType && /^\d{1,2}$/.test(logonType) ? { fields: { logonType: Number(logonType) } } : {}),
    rawLine: line,
    parserUsed: "snare-windows",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 51c. Windows Defender detection events forwarded as syslog text (1116/1117)
//   "... Windows Defender Antivirus has detected malware ... Name: Trojan:...
//    Severity: Severe ... Action: Quarantine"
//   The BSD catch was claiming these at level info — a Severe trojan detection
//   with the severity, threat name and file path all discarded.
// ══════════════════════════════════════════════════════════════════════════════
export function parseWindowsDefenderText(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/Windows Defender(?: Antivirus)? has (?:detected|taken action)|Microsoft-Windows-Windows-Defender/i.test(line)) return null;
  const threat = line.match(/\bName:\s*([^\s]+)/)?.[1];
  const sev = line.match(/\bSeverity:\s*(\w+)/i)?.[1];
  const path = line.match(/\bPath:\s*(?:file:_)?([^\s]+)/i)?.[1];
  const user = line.match(/\bUser:\s*(?:[A-Za-z0-9_.-]+\\)?([A-Za-z0-9_.@-]+)/)?.[1];
  const act = line.match(/\bAction:\s*(\w+)/i)?.[1];
  const procName = line.match(/\bProcess Name:\s*([^\s]+)/i)?.[1];
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  const host = bsdTs ? line.split(/\s+/)[3] : undefined;
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "windows-defender",
    level: /severe|high|critical/i.test(sev ?? "") ? "error" : "warn",
    category: "antivirus",
    message: `Defender detection: ${threat ?? "malware"}${sev ? ` severity=${sev}` : ""}${path ? ` path=${path}` : ""}${act ? ` action=${act}` : ""}`.substring(0, 400),
    user: safeUser(user),
    hostname: host,
    application: procName,
    action: act?.toLowerCase(),
    rawLine: line,
    parserUsed: "windows-defender-text",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 52. Azure AD / Entra ID Sign-In Logs (JSON)
// ══════════════════════════════════════════════════════════════════════════════

/**
 * The Entra error codes that mean the sign-in was INTERRUPTED, not refused.
 *
 * Entra's own portal files a sign-in under one of three statuses — Success,
 * Failure, **Interrupted** — and this parser only had two. Every non-zero
 * resultType became `outcome: failure`, which put the third class into the one
 * column that answers "did the credential fail". The cost was measured by
 * tools/bench-threshold-false-positives.ts the day it started filling the
 * normalized payload: both `Brute Force` rules — which read `event.outcome`
 * and `category`, deliberately, because no regex is 55 vendors' sentence for a
 * failed login — fired on an attack-free hour, at HIGH and at CRITICAL,
 * grouped by source address. The traffic that did it was `50199`, the
 * CmsiInterrupt every device-code sign-in emits while it waits for the user,
 * arriving from one office NAT.
 *
 * Each code below is a DEMAND FOR MORE INTERACTION, which the client then
 * supplies: interaction on a silent token refresh (50058, 50140), an MFA
 * challenge or enrolment (50072, 50074, 50076, 50079, 50158), a device
 * requirement (50097, 50129), a password-reset interrupt (50125), or a
 * re-authentication (50143, 50173, 50199). None of them says anything about
 * the credential presented, so the honest answer to "did it work" is ECS's
 * third value, `unknown`.
 *
 * WHAT IS DELIBERATELY NOT HERE: 53000–53004 (Conditional Access BLOCKED the
 * sign-in) and 500121 (the user DENIED the MFA prompt, which means the password
 * was right). Both are real failures of the sign-in and `failure` is the true
 * answer for them — they are not a credential guess either, but that is a
 * statement about brute force, so the two brute-force rules exclude them by
 * code in their own conditions rather than having this parser misreport the
 * outcome. A fix in the wrong place is still a wrong field.
 *
 * The MESSAGE is left alone: it keeps `FAILED sign-in: … errorCode=50199`,
 * because `FAILED` there has come to mean "not a success" and two shipped rules
 * use it as exactly that negation (pack04's and pack05's `^FAILED sign-in`),
 * which an interrupt must keep satisfying. The code itself is in the message
 * for any rule that needs to tell the classes apart, and three already do.
 */
export const _AAD_INTERRUPT_CODES = new Set([
  "50058", "50072", "50074", "50076", "50079", "50097",
  "50125", "50129", "50140", "50143", "50158", "50173", "50199",
]);

export function parseAzureADSignIn(obj: any): NormalizedLog | null {
  // Accept both the bare Graph shape and the Azure Monitor envelope where
  // the sign-in payload is wrapped in obj.properties.
  const p = obj.properties && (obj.properties.signInIdentifier
                            || obj.properties.userPrincipalName
                            || obj.properties.appDisplayName
                            || obj.properties.conditionalAccessStatus
                            || obj.properties.clientAppUsed)
            ? obj.properties : obj;
  if (!p.userPrincipalName && !p.signInIdentifier && !p.appDisplayName && !p.conditionalAccessStatus && !p.clientAppUsed) return null;
  // Must have sign-in specific fields
  if (!p.status && !p.conditionalAccessStatus && !p.ipAddress && p.clientAppUsed === undefined) return null;

  // THE OUTCOME IS STATED TWICE, IN TWO SHAPES, AND ONLY ONE WAS READ. The
  // Graph shape carries `status.errorCode` (a number). The Azure Monitor
  // envelope — which is how an M365 tenant actually ships sign-in logs, via
  // diagnostic settings — carries `resultType` (a STRING: "0" for success, the
  // Entra error code otherwise) and `resultDescription` for the prose. Reading
  // only the first meant a real failure came out as:
  //
  //   OK sign-in: jdoe@contoso.com via Office 365
  //
  // for `resultType: "50126"`, which is an invalid password. Through that route
  // EVERY failed sign-in read as a success: no FAILED, no errorCode, nothing for
  // a brute-force, spray or lockout rule to match on. This is the same defect
  // class as the Key Vault parser testing for `Failed` when Azure writes
  // `Failure` — a refusal indistinguishable from an allow.
  const rt = p.resultType === undefined || p.resultType === null ? "" : String(p.resultType).trim();
  const rtFailed = rt !== "" && rt !== "0" && !/^(none|success)$/i.test(rt);
  const failed = (p.status?.errorCode !== 0 && p.status?.errorCode !== undefined) || rtFailed;
  const errCode = p.status?.errorCode ?? (rtFailed ? rt : undefined);
  // Interrupted, in Entra's own vocabulary — see _AAD_INTERRUPT_CODES. Read from
  // whichever shape stated the code, because the Graph export puts a NUMBER in
  // status.errorCode and the diagnostic-settings export a STRING in resultType,
  // and a set keyed on one spelling is inert for every customer on the other
  // path. That exact asymmetry shipped once already, in the password-spray
  // negation, and was found by replaying the same record down both routes.
  const interrupted = failed && errCode !== undefined
    && _AAD_INTERRUPT_CODES.has(String(errCode).trim());
  const failureReason = p.status?.failureReason || p.resultDescription || "";
  // The protocol the client spoke. Entra records it on every sign-in and it was
  // dropped, which left the library unable to see legacy authentication at all:
  // IMAP4, POP3, SMTP Auth and "Other clients" are the protocols that cannot do
  // multi-factor and are therefore the way an attacker with a password gets past
  // it. `MFA Bypass Using Legacy Authentication Protocol` was waiting for a log
  // to say `imap.*auth.*mfa.*bypass`; this is what the log actually says.
  const clientApp = String(p.clientAppUsed ?? "").trim();
  const user = p.userPrincipalName || p.signInIdentifier;

  // Identity Protection risk fields attached to the sign-in. A SUCCESSFUL
  // sign-in with `riskLevelAggregated=high` and `riskState=atRisk` is the
  // canonical "compromised credentials in use right now" signal — most
  // SIEMs leave it at `info` because the status code is 0. Escalate.
  const riskLevelAgg     = String(p.riskLevelAggregated     ?? "").toLowerCase();
  const riskLevelDuring  = String(p.riskLevelDuringSignIn   ?? "").toLowerCase();
  const riskState        = String(p.riskState               ?? "").toLowerCase();
  const riskEventTypes   = Array.isArray(p.riskEventTypes)    ? p.riskEventTypes
                        : Array.isArray(p.riskEventTypes_v2) ? p.riskEventTypes_v2
                        : [];
  const hasHighRisk = riskLevelAgg === "high" || riskLevelDuring === "high"
                   || riskState === "confirmedcompromised"
                   || (riskState === "atrisk" && (riskLevelAgg === "high" || riskLevelDuring === "high"));
  const hasMedRisk = !hasHighRisk
                   && (riskLevelAgg === "medium" || riskLevelDuring === "medium"
                       || riskState === "atrisk");

  const level: "error" | "warn" | "info" = hasHighRisk
    ? "error"
    : (failed || hasMedRisk ? "warn" : "info");

  const riskTag = hasHighRisk || hasMedRisk
    ? ` risk=${riskLevelAgg || riskLevelDuring || riskState}${riskEventTypes.length ? `(${riskEventTypes.slice(0,3).join(",")})` : ""}`
    : "";

  // THE DEVICE VERDICT, which Entra states and this parser was dropping.
  // `deviceDetail.isCompliant` is Intune's answer to "is this machine managed and
  // healthy", and a sign-in that SUCCEEDS from a device answered `false` is the
  // whole of what a device-trust rule has to see. Measured: that record raised
  // nothing anywhere in the library, because the only place the flag existed was
  // the raw document — so it resolved for a customer POSTing JSON to the ingest
  // API and not for one shipping the same sign-ins by syslog.
  //
  // Stated only when it is false: a compliant device is the ordinary case and
  // naming it on every sign-in would put a token on millions of lines for nothing.
  const deviceCompliant = p.deviceDetail?.isCompliant;
  const complianceTag = deviceCompliant === false ? " deviceCompliant=false" : "";

  return {
    timestamp: p.createdDateTime ? vendorTime(p.createdDateTime) : obj.time ? vendorTime(obj.time) : new Date(),
    source: "azure-ad",
    level,
    category: "authentication",
    // The Entra error CODE is the machine-readable part of a sign-in failure and
    // the thing rules key on: 50126 is a bad password, 50053 an account
    // lockout, 53003 a Conditional Access block, 50076 an MFA challenge. Only
    // the prose failureReason was surfaced, so a rule could not distinguish a
    // password-spray victim from a CA-blocked session, and localized tenants
    // send that prose in their own language.
    message: `${failed ? "FAILED" : "OK"} sign-in: ${user || "unknown"} via ${p.appDisplayName || "unknown"}`
      + (clientApp ? ` clientApp=${clientApp}` : "")
      + (failed ? ` errorCode=${errCode ?? "?"}${failureReason ? ` (${failureReason})` : ""}` : "")
      + riskTag + complianceTag,
    sourceIp: safeIp(p.ipAddress), user, hostname: p.deviceDetail?.displayName,
    action: hasHighRisk || hasMedRisk
      ? (riskEventTypes[0] ?? `risky_sign_in_${riskLevelAgg || riskLevelDuring || riskState}`)
      : (interrupted ? "sign_in_interrupted" : failed ? "sign_in_failure" : "sign_in_success"),
    // `failed` is read from `status.errorCode` — Entra's authoritative,
    // machine-readable answer to whether the sign-in worked — and it was spent
    // on the word FAILED in the message and nowhere else. When the sign-in is
    // RISKY the action above becomes the risk label, so the outcome was lost
    // altogether: `risky_sign_in_high` on a message reading "FAILED sign-in"
    // left the column that answers "did it work" empty on exactly the records
    // an analyst triages first. State it where it is asked for.
    // NO OUTCOME for an interrupt, which is how this house spells ECS's third
    // value: normalizeOutcomeFields deliberately discards `unknown` — "where the
    // record does not say whether the attempt succeeded, the column has no
    // answer, and an empty field says so honestly" — so the decision is stated
    // here, at the source, rather than written and then thrown away downstream.
    // The same judgement normalizeAction's own docstring already records for an
    // MFA `challenge`: a prompt is not a terminal outcome.
    //
    // THE `action` ABOVE IS PART OF THIS FIX, not a tidy-up. Leaving it at
    // `sign_in_failure` would have refilled the column immediately: _deriveOutcome
    // reads an action carrying a `failed`/`failure` token as the outcome whatever
    // the event was about, so the field cleared here comes straight back as
    // `failure` and the brute-force rules count the interrupt again.
    // The key is OMITTED rather than set to undefined, because `fields` is typed
    // `Record<string, string | number>` and an explicit undefined does not satisfy
    // it — tsc catches that, and it is the right complaint: "the column has no
    // answer" is an absent key, not a key holding nothing.
    fields: interrupted ? {} : { outcome: failed ? "failure" : "success" },
    application: p.appDisplayName,
    rawLine: JSON.stringify(obj),
    parserUsed: "azure-ad",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 53. AWS GuardDuty (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseGuardDuty(obj: any): NormalizedLog | null {
  // Bare obj.severity + obj.resource matches generic alert JSON.
  // GuardDuty findings always carry schemaVersion / arn /
  // service.serviceName=='guardduty' / detectorId.
  if (!obj.schemaVersion && !obj.detectorId && obj.service?.serviceName !== 'guardduty'
      && (typeof obj.arn !== "string" || !/^arn:aws:guardduty:/.test(obj.arn))
      && obj.vendor !== 'guardduty' && obj.source !== 'guardduty') {
    return null;
  }
  if (!obj.type && !obj.severity && !obj.service?.serviceName) return null;
  if (!obj.accountId && !obj.resource) return null;

  const sev = obj.severity || 0;
  const netConn = obj.service?.action?.networkConnectionAction;
  const apiCall = obj.service?.action?.awsApiCallAction;
  // EKS/Kubernetes findings use a THIRD action shape that was never read, so a
  // Discovery:Kubernetes/SuccessfulAnonymousAccess — system:anonymous listing
  // secrets from a remote IP — arrived with no actor, no source IP and no cluster:
  // only the finding type survived, which is the one part a responder already knows.
  const k8sCall = obj.service?.action?.kubernetesApiCallAction;
  const k8sUser = obj.resource?.kubernetesDetails?.kubernetesUserDetails;
  const k8sCluster = obj.resource?.eksClusterDetails?.name;
  const k8sWorkload = obj.resource?.kubernetesDetails?.kubernetesWorkloadDetails;
  // DNS_REQUEST / PORT_PROBE name the malicious indicator in their own sub-shapes;
  // without them the finding reported only the victim's own address.
  const dnsReq = obj.service?.action?.dnsRequestAction;
  // GuardDuty Runtime Monitoring (EKS / ECS / EC2) reports the PROCESS, and it
  // was dropped whole. A finding whose payload read
  // `runtimeDetails.process = { name: "xmrig", executablePath: "/tmp/xmrig" }`
  // normalized to the title alone — "A new binary executed in a container" —
  // so the miner's name and the /tmp path, which are the entire finding, never
  // reached the only text a rule can read. Five shipped rules were dark on it:
  // two cryptomining, two /tmp-execution, one malicious-container-image.
  const runtimeProc = obj.service?.runtimeDetails?.process
    ?? obj.service?.action?.runtimeDetails?.process;
  const portProbe = obj.service?.action?.portProbeAction?.portProbeDetails?.[0];
  const instanceNets = obj.resource?.instanceDetails?.networkInterfaces;
  return {
    timestamp: obj.updatedAt || obj.createdAt ? vendorTime(obj.updatedAt || obj.createdAt) : new Date(),
    source: "guardduty", level: sev >= 7 ? "error" : sev >= 4 ? "warn" : "info", category: "cloud_threat",
    // `title || type` dropped the finding TYPE whenever a title existed, which
    // is always. The type — `UnauthorizedAccess:EC2/SSHBruteForce` — is
    // GuardDuty's canonical identifier: it is what every AWS runbook, Sigma rule
    // and detection reference keys on, while the title is prose that varies with
    // the resource name. Severity reached `level` but never the message, so a
    // rule thresholding on it had nothing to read. Both are now carried
    // alongside the title rather than instead of it.
    message: [obj.title || "",
              obj.type ? `type=${obj.type}` : "",
              obj.severity !== undefined && obj.severity !== null ? `severity=${obj.severity}` : "",
              // A SAMPLE FINDING IS SYNTHETIC AND SAID SO, and this was the one field
              // dropped. `CreateSampleFindings` is how an account tests its own
              // pipeline, and AWS stamps `sample: true` on what it generates — with
              // real finding types and placeholder resources. Measured on the clean
              // corpus, a sample `UnauthorizedAccess:IAMUser/AnomalousBehavior` raised
              // `AWS GuardDuty Finding - High Severity` 100 times out of 100: the
              // customer presses the button that says "generate test findings" and the
              // product tells them they are compromised. A negation can only read the
              // composed message, so the flag has to reach it to be excludable.
              obj.sample === true ? "sample=true" : "",
              obj.archived === true ? "archived=true" : "",
              // WHICH KEY TO ROTATE. `user` carried the IAM user name, but the alert
              // text never named the credential, and for a key-misuse finding that is
              // the whole response. A key ID is an identifier, not a secret — AWS
              // stamps it on every CloudTrail record — so naming it costs nothing and
              // saves the responder a console hunt.
              obj.resource?.accessKeyDetails?.accessKeyId ? `accessKey=${obj.resource.accessKeyDetails.accessKeyId}` : "",
              obj.description ? `— ${obj.description}` : "",
              k8sUser?.username ? `k8sUser=${k8sUser.username}` : "",
              Array.isArray(k8sUser?.groups) && k8sUser.groups.length ? `k8sGroups=${k8sUser.groups.join(",")}` : "",
              k8sCluster ? `cluster=${k8sCluster}` : "",
              k8sWorkload?.namespace ? `ns=${k8sWorkload.namespace}` : "",
              k8sCall ? `${k8sCall.verb ?? ""} ${k8sCall.requestUri ?? ""} status=${k8sCall.statusCode ?? ""}`.trim() : "",
              runtimeProc?.executablePath ? `exec=${runtimeProc.executablePath}` : "",
              runtimeProc?.name && runtimeProc.name !== runtimeProc.executablePath ? `proc=${runtimeProc.name}` : "",
              runtimeProc?.parentUuid || runtimeProc?.parent?.name ? `parent=${runtimeProc.parent?.name ?? runtimeProc.parentUuid}` : "",
              dnsReq?.domain ? `domain=${dnsReq.domain}` : "",
              portProbe?.remoteIpDetails?.ipAddressV4 ? `probeFrom=${portProbe.remoteIpDetails.ipAddressV4}` : "",
             ].filter(Boolean).join(" ").substring(0, 500),
    // The REMOTE party is the indicator. Falling back to the instance's own
    // addresses reported the VICTIM as the source on DNS_REQUEST / PORT_PROBE.
    sourceIp: safeIp(netConn?.remoteIpDetails?.ipAddressV4
              || apiCall?.remoteIpDetails?.ipAddressV4
              || k8sCall?.remoteIpDetails?.ipAddressV4
              || portProbe?.remoteIpDetails?.ipAddressV4)
              || instanceNets?.[0]?.privateIpAddresses?.[0]?.privateIpAddress || instanceNets?.[0]?.publicIp,
    destinationIp: safeIp(netConn?.localIpDetails?.ipAddressV4),
    port: safePort(netConn?.localPortDetails?.port ?? netConn?.remotePortDetails?.port),
    protocol: safeProto(netConn?.protocol ? netConn.protocol.toLowerCase() : undefined),
    action: normalizeAction(obj.service?.action?.actionType),
    user: safeUser(obj.resource?.accessKeyDetails?.userName
      || k8sUser?.username
      || obj.resource?.iamInstanceProfile?.arn?.split("/").pop()),
    hostname: obj.resource?.instanceDetails?.instanceId || k8sCluster,
    rawLine: JSON.stringify(obj), parserUsed: "guardduty",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 54. AWS WAF Logs (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseAWSWAF(obj: any): NormalizedLog | null {
  // AWS-specific discriminators. Without one of these, a GCP Cloud Armor
  // log (which also has obj.httpRequest) or any other WAF-shaped JSON gets
  // mis-attributed to AWS.
  const isAws = obj.webaclId || obj.terminatingRuleId || obj.terminatingRuleType
    || obj.terminatingRuleMatchDetails || obj.rateBasedRuleList
    || (typeof obj.httpRequest?.clientIp === "string" && (obj.action === "BLOCK" || obj.action === "ALLOW" || obj.action === "COUNT"));
  if (!isAws) return null;

  // ── The WAF said WHY it blocked, and which client. None of it survived ─────
  //
  // The message was `BLOCK POST /login from 203.0.113.7` — the verdict and the
  // path, and nothing about the request that earned the verdict. Four facts the
  // record carries were dropped:
  //
  //   • terminatingRuleId  — WHICH rule fired (SQLiRule, XSSRule, a rate rule).
  //     Without it an operator tuning a noisy WAF cannot tell from the alert
  //     which rule to tune.
  //   • httpRequest.args   — the payload. `user=admin%27+OR+1%3D1` IS the SQL
  //     injection; the alert described a POST to /login.
  //   • User-Agent         — `sqlmap/1.7`. Three shipped rules key on it:
  //     "Web Application Vulnerability Scanner" and "User Agent String Anomaly
  //     - Known Malware Tool" could not fire on any WAF event at all.
  //   • country            — the geo the WAF already resolved.
  //
  // Appended after the existing tokens, so anything matching the old prefix
  // keeps matching. args and User-Agent are attacker-controlled and this string
  // is fed to ~1750 rule regexes on the hot path, so both are capped.
  const hr = obj.httpRequest ?? {};
  const headers: any[] = Array.isArray(hr.headers) ? hr.headers : [];
  const ua = headers.find((h: any) => String(h?.name ?? "").toLowerCase() === "user-agent")?.value;
  const wafBits = [
    obj.terminatingRuleId ? `rule=${String(obj.terminatingRuleId).slice(0, 80)}` : "",
    typeof ua === "string" && ua ? `ua=${ua.slice(0, 200)}` : "",
    typeof hr.args === "string" && hr.args ? `args=${hr.args.slice(0, 200)}` : "",
    hr.country ? `country=${String(hr.country).slice(0, 8)}` : "",
  ].filter(Boolean).join(" ");
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "aws-waf", level: obj.action === "BLOCK" ? "warn" : "info", category: "waf",
    message: `${obj.action || ""} ${obj.httpRequest?.httpMethod || ""} ${obj.httpRequest?.uri || ""} from ${obj.httpRequest?.clientIp || ""}${wafBits ? ` ${wafBits}` : ""}`,
    sourceIp: safeIp(obj.httpRequest?.clientIp), action: obj.action,
    fields: {
      ...(obj.terminatingRuleId ? { wafRule: String(obj.terminatingRuleId).slice(0, 120) } : {}),
      ...(typeof ua === "string" && ua ? { userAgent: ua.slice(0, 300) } : {}),
      ...(hr.country ? { country: String(hr.country).slice(0, 8) } : {}),
    },
    rawLine: JSON.stringify(obj), parserUsed: "aws-waf",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 55. AWS S3 Access Logs
// ══════════════════════════════════════════════════════════════════════════════

export function parseS3AccessLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // bucket_owner bucket [date] remote_ip requester request_id operation key ...
  const m = line.match(/^(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+("[^"]*")\s+(\d+)/);
  if (!m) return null;

  // Extract username from ARN (arn:aws:iam::account:user/name or arn:aws:iam::account:root)
  const rawUser = m[5] !== "-" ? m[5] : undefined;
  const user = rawUser?.includes("arn:aws:") ? rawUser.split(":").pop()?.split("/").pop() : rawUser;
  const operation = m[7]; // e.g. REST.PUT.OBJECT, REST.GET.OBJECT, REST.DELETE.OBJECT
  const httpAction = operation?.split(".")[1]?.toLowerCase(); // PUT, GET, DELETE etc.

  return {
    // CLF bracket date "06/Feb/2019:00:00:38 +0000" is NOT parseable by `new Date`
    // as-is (→ Invalid Date → clamped to ingest time downstream). S3 access logs are
    // always batch-delivered hours late, so that stamped every event at ingest time,
    // breaking time-series/retention/correlation windows. Normalize like
    // parseWebAccessLog: slashes → spaces and the first colon → space.
    timestamp: vendorTime(m[3].replace(/\//g, " ").replace(":", " ")), source: "s3-access",
    level: parseInt(m[10]) >= 400 ? "warn" : "info", category: "cloud",
    message: `${operation} ${m[8]} on s3://${m[2]} by ${user || "anon"} → HTTP ${m[10]}`,
    sourceIp: safeIp(m[4]), user,
    // Keep the actual operation verb (get/put/delete). The old code hard-coded
    // PUT and DELETE to "allow", losing the verb and — worse — reporting "allow"
    // on a 403-denied write. The HTTP status (m[10]) already drives level.
    action: normalizeAction(httpAction),
    application: "s3",
    rawLine: line, parserUsed: "s3-access",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 56. Google Workspace Audit (JSON)
// ══════════════════════════════════════════════════════════════════════════════

/**
 * The Workspace event's own parameters, flattened into the message.
 *
 * A Reports API record states the operation and the actor and puts everything
 * that distinguishes one instance from another in `events[].parameters`. None
 * of it was read, so every admin action in a tenant collapsed to the same
 * string: `GRANT_ADMIN_PRIVILEGE by admin@corp.com` said somebody had been made
 * an administrator without saying who, or of what — a super-admin grant and a
 * helpdesk-role grant were byte-identical. `CREATE_USER by admin@corp.com` was
 * every account creation in the domain, so "which accounts were created last
 * week" could not be answered from the data at all.
 *
 * This is the same defect, and the same fix, that the Azure AD parser's
 * `targetResources` work and the Okta parser's `target` array already applied.
 * Workspace simply never got it.
 *
 * ALLOW-LISTED rather than rendered whole, on the same reasoning as the ARM
 * request body: Google's audit parameters are a curated schema today, and a
 * field added to it next year should be ignored rather than copied into the
 * message, the alert, and every downstream record of both. Values are bounded —
 * an OAuth `scope` parameter alone can run to hundreds of characters.
 */
export function _gwParams(event: any): string {
  const params = event?.parameters;
  if (!Array.isArray(params)) return "";
  const WANTED: Record<string, string> = {
    USER_EMAIL: "target", PRIVILEGE_NAME: "privilege", ROLE_NAME: "role",
    GROUP_EMAIL: "group", ORG_UNIT_NAME: "orgUnit", DOMAIN_NAME: "domain",
    SERVICE_NAME: "service", SETTING_NAME: "setting",
    NEW_VALUE: "newValue", OLD_VALUE: "oldValue",
    APP_NAME: "app", app_name: "app", client_id: "clientId", scope: "scope",
    // Drive's ACL parameters, which are lowercase. `visibility` is the entire
    // security content of a sharing change: without it a document made
    // PUBLIC and one made private are the same record. The allow-list was
    // added for ADMIN events two releases ago and carried none of these, so
    // Drive records reached the message with the event name and nothing else.
    doc_title: "doc", doc_type: "docType", visibility: "visibility",
    old_visibility: "oldVisibility", target_domain: "targetDomain",
    target_user: "targetUser", owner: "owner", visibility_change: "visibilityChange",
  };
  const out: string[] = [];
  for (const p of params) {
    const key = WANTED[String(p?.name ?? "")];
    if (!key) continue;
    const v = p?.value ?? p?.boolValue ?? (Array.isArray(p?.multiValue) ? p.multiValue.join(",") : undefined);
    if (v === undefined || v === null || v === "") continue;
    out.push(`${key}=${String(v).slice(0, 200)}`);
  }
  return out.join(" ");
}

export function parseGoogleWorkspace(obj: any): NormalizedLog | null {
  // Bare obj.events steals any '{events:[...]}' shape, and a bare actor.email
  // steals OTHER vendors' alert JSON (documented collision: MCAS records carry
  // actor.email too). Require the Google-shaped id wrapper, or actor.email
  // TOGETHER WITH the Workspace events array — real Workspace audit records
  // always carry events[].
  if (!obj.id?.applicationName && !obj.id?.uniqueQualifier
      && !(obj.actor?.email && Array.isArray(obj.events))) return null;
  const event = obj.events?.[0];
  return {
    timestamp: obj.id?.time ? vendorTime(obj.id.time) : new Date(),
    source: `gworkspace-${obj.id?.applicationName || "admin"}`,
    level: /login_failure|suspicious|account_disabled|2sv/i.test(event?.name || "") ? "warn" : "info",
    category: /login|sign_in|2sv/i.test(event?.name || "") ? "authentication" : "cloud",
    message: `${event?.name || ""} by ${obj.actor?.email || "unknown"}${
      _gwParams(event) ? ` ${_gwParams(event)}` : ""}`,
    sourceIp: safeIp(obj.ipAddress), user: safeUser(obj.actor?.email),
    // WHOSE PASSWORD CHANGED. The Admin Reports API carries an operation's
    // details as `events[].parameters[]` name/value pairs, and the parameter
    // NAMING a person is what makes this safe: `USER_EMAIL` on a
    // CHANGE_PASSWORD / DELETE_USER / SUSPEND_USER is the account acted upon,
    // not the admin in `actor.email`. The corpus holds a CHANGE_PASSWORD whose
    // actor is admin@example.com and whose USER_EMAIL is user@example.com, and
    // only the admin reached a column — so "who had their password reset" could
    // not be asked. Only these parameter names are read; `owner` on a download
    // is a document's owner, which is not the target of the action.
    ...((): Record<string, never> | { fields: { targetUser: string } } => {
      const params: any[] = Array.isArray(event?.parameters) ? event.parameters : [];
      const named = params.find((x) => /^(?:USER_EMAIL|TARGET_USER_EMAIL|AFFECTED_USER_EMAIL)$/i.test(String(x?.name)));
      const tgt = targetPrincipal(named?.value);
      return tgt && tgt.toLowerCase() !== String(obj.actor?.email ?? "").toLowerCase()
        ? { fields: { targetUser: tgt } } : {};
    })(),
    // events[].name is the canonical Workspace operation (CHANGE_PASSWORD /
    // login_success / download) — the pivot value for detection rules.
    action: event?.name,
    rawLine: JSON.stringify(obj), parserUsed: "google-workspace",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 57. Cisco Meraki (syslog)
// ══════════════════════════════════════════════════════════════════════════════

export function parseMeraki(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Meraki syslog: requires either Meraki-specific event keywords or meraki hostname + type= KV
  // `ids-alerts` is the Dashboard CATEGORY name; the syslog line carries the
  // EVENT TYPE, which is `ids_alerted` — underscore, past tense. Neither that
  // nor a hostname like "mx-branch-01" matched, so an IDS alert for an SMB
  // remote-code-execution attempt reached no Meraki parser at all.
  const hasMerakiKeywords = /\bflows\b|\burls\b|\bids-alerts\b|\bsecurity_event\b|\bair_marshal\b/i.test(line)
    || /\btype=(?:ids_alerted|security_filtering_file_scanned|security_filtering_disposition_change|8021x_\w+|vpn_\w+|content_filtering_block)\b/i.test(line);
  const hasMerakiDevice = /\bmeraki\b|\bMX\d+|\bMS\d+|\bMR\d+|\b(?:mx|ms|mr|mv|mg)-[a-z0-9-]+\b/i.test(line);
  if (!hasMerakiKeywords && !(hasMerakiDevice && /\btype=\w+/.test(line))) return null;

  const srcMatch = line.match(/src=(\S+)/);
  const dstMatch = line.match(/dst=(\S+)/);
  // `ids_alerted` is the event TYPE the syslog line actually carries; only the
  // dashboard's hyphenated category name was tested, so an IDS alert was filed
  // as a routine firewall event at level info — with a Snort priority of 1,
  // the highest the signature set defines.
  const isIDS = /ids-alerts|ids_alerted|security_event|air_marshal|security_filtering/i.test(line);
  const proto = line.match(/\bprotocol[=:\s]+(\w+)/i)?.[1]?.toLowerCase()
    ?? line.match(/\b(tcp|udp|icmp)\b/i)?.[1]?.toLowerCase();

  // Ports live either inside src=ip:port / dst=ip:port or in the flows
  // format's separate sport=/dport= fields.
  const srcPort = srcMatch?.[1]?.includes(":") ? parseInt(srcMatch[1].split(":")[1])
    : safePort(line.match(/\bsport[=:](\d+)/i)?.[1]);
  const dstPort = dstMatch?.[1]?.includes(":") ? parseInt(dstMatch[1].split(":")[1])
    : safePort(line.match(/\bdport[=:](\d+)/i)?.[1]);
  const user = line.match(/\buser[=:\s]+(\S+)/i)?.[1];
  const action = line.match(/\btype=(\w+)/i)?.[1]; // e.g. type=8021x_auth
  // The MX's three everyday record types, as Meraki's syslog reference gives
  // them: `flows … pattern: <allow|deny> <rule>`, `urls … request: <METHOD> <url>`
  // and `security_event ids_alerted … [decision=blocked] message: <text>`.
  const flowPattern = line.match(/\sflows\s.*?\bpattern:\s*(.+)$/)?.[1]?.trim();
  const flowVerdict = flowPattern ? (/^(?:deny|drop|block)\b/i.test(flowPattern) ? "block" : /^allow\b/i.test(flowPattern) ? "allow" : undefined)
    : line.match(/\sflows\s+(allow|deny)\b/)?.[1]?.replace("deny", "block");
  const urlReq = line.match(/\surls\s.*?\brequest:\s*(\w+)\s+(\S+)/);
  const idsDecision = /\bdecision=blocked\b/.test(line) ? "block" : /\bids_alerted\b|\bids-alerts\b/.test(line) ? "detect" : undefined;

  return {
    timestamp: new Date(), source: "meraki",
    // Snort priority 1 is the most severe band the signature set defines.
    level: isIDS ? (/\bpriority=1\b/.test(line) ? "error" : "warn") : "info",
    category: isIDS ? "ids" : urlReq ? "proxy" : "firewall",
    ...(urlReq ? { fields: { url: urlReq[2].slice(0, 400), requestMethod: urlReq[1] } } : flowPattern ? { fields: { rule: flowPattern.slice(0, 200) } } : {}),
    // The signature id and the alert text are what an IDS record is FOR, and
    // the message was the whole raw line — timestamp, host and all — so the
    // detection was buried in transport framing.
    message: (() => {
      if (urlReq) return `${urlReq[1]} ${urlReq[2]}`.slice(0, 600);
      if (flowPattern) return `flow ${flowVerdict ?? ""} ${srcMatch?.[1] ?? "?"} -> ${dstMatch?.[1] ?? "?"}${dstPort ? `:${dstPort}` : ""} ${proto ?? ""} pattern="${flowPattern}"`.replace(/\s+/g, " ").trim();
      const sig = line.match(/\bsignature=(\S+)/i)?.[1];
      const text = line.match(/\bmessage:\s*(.+)$/i)?.[1];
      return text || sig
        ? [`${line.match(/\btype=(\w+)/i)?.[1] ?? "event"}`,
           sig ? `signature=${sig}` : "", text ? `— ${text.trim()}` : ""].filter(Boolean).join(" ")
        : line;
    })(),
    sourceIp: safeIp(srcMatch?.[1]?.split(":")[0]),
    destinationIp: safeIp(dstMatch?.[1]?.split(":")[0]),
    port: safePort(dstPort ?? srcPort),
    protocol: safeProto(proto),
    user: safeUser(user),
    action: normalizeAction(action) ?? flowVerdict ?? idsDecision
      ?? (urlReq ? undefined : /[Aa]llow/i.test(line) ? "allow" : /[Dd]eny|[Bb]lock/i.test(line) ? "block" : undefined),
    rawLine: line, parserUsed: "meraki",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 58. Ubiquiti UniFi (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseUniFi(obj: any): NormalizedLog | null {
  // sw / ap / site_id are pretty UniFi-distinctive; 'controller' is too
  // generic (Rails / Spring / k8s all use it as a string). Drop the bare
  // 'controller' check; UniFi installs always also expose a switch/AP id
  // or a known subsystem.
  // …and `mac`, `ap` and `site_id` are UNIVERSAL wireless/NAC vocabulary, not
  // UniFi markers: Cisco WLC, Ruckus SmartZone, Aruba ClearPass, FortiNAC,
  // PacketFence, Juniper Mist, Imperva and ManageEngine ServiceDesk each emit
  // one of them, and all nine were claimed here and stamped `source: "unifi"` —
  // putting another vendor's APs and switches into the Ubiquiti inventory and
  // reducing the record to `msg`. UniFi's own marker is the controller event
  // `key` (`EVT_*`) or its display-name fields; the generic ones are accepted
  // only alongside a UniFi subsystem.
  const uniSubsystem = typeof obj.subsystem === "string"
    && (obj.subsystem === "wan" || obj.subsystem === "lan" || obj.subsystem === "wlan"
        || /ids|ips|threat/i.test(obj.subsystem));
  // A UniFi controller event carries `key`; a UniFi client/device record from
  // the site API carries the controller's own field names instead.
  const uniMarker = (typeof obj.key === "string" && obj.key.startsWith("EVT_"))
    || uniSubsystem || obj.unifi || obj.ap_displayName || obj.sw_name || obj.gw_name
    || obj.ap_mac || obj.essid || obj.unifi_device || obj.controller_version;
  if (!uniMarker) return null;
  if (!obj.sw && !obj.ap && !obj.site_id && !obj.mac && !uniSubsystem) return null;
  // The verdict list had `block` but not `drop`, and a UniFi gateway writes
  // DROP: `msg="WAN_LOCAL rule DROP"` came out `level: info` with NO `action` at
  // all. Both sibling shapes of the same event get it right — parseUniFiSyslog
  // sets action deny/allow, and the same drop shipped as an iptables kernel line
  // gives action=block, level=warn — so the JSON path was the one shape of three
  // that reported a firewall drop as routine and stated no verdict. A filter on
  // action=block returns the estates that ship syslog and silently omits the
  // ones that ship controller JSON.
  const uniVerdict = String(obj.msg || obj.key || "");
  const uniDrop = /\b(?:drop|dropped|block|blocked|deny|denied|reject|rejected)\b/i.test(uniVerdict);
  const uniAlert = /\b(?:alert|threat|error)\b/i.test(uniVerdict);
  return {
    timestamp: obj.datetime || obj.time ? vendorTime(obj.datetime || obj.time) : new Date(),
    source: "unifi", level: uniDrop || uniAlert ? "warn" : "info",
    category: /IPS|IDS|threat/i.test(obj.subsystem || obj.key || "") ? "ids" : "network",
    message: obj.msg || `${obj.key || ""} ${obj.subsystem || ""}`,
    sourceIp: safeIp(obj.src_ip || obj.client_ip), hostname: obj.sw || obj.ap,
    // Reported, not inferred: the verdict is the gateway's own word in `msg`.
    action: uniDrop ? "block" : undefined,
    fields: uniDrop ? { outcome: "blocked" } : undefined,
    rawLine: JSON.stringify(obj), parserUsed: "unifi",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 59. Citrix NetScaler / ADC (syslog)
// ══════════════════════════════════════════════════════════════════════════════

export function parseCitrixADC(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/APPFW|SSLVPN|AAATM|\bAAA\b|TCP|HTTP|ROUTING|EVENT|UI|API|SNMP/.test(line)
      || !/NetScaler|Citrix|ns\d|\d+-PPE-\d+/i.test(line)) return null;
  const module = line.match(/\b(APPFW|SSLVPN|AAATM|AAA|TCP|HTTP|ROUTING|EVENT|UI|API)\b/)?.[1];
  // Native syslog event token follows the module name: 'SSLVPN LOGIN 1234567'
  // / 'AAA LOGIN_FAILED 1234568'.
  const evt = line.match(/\b(LOGIN_FAILED|LOGIN|LOGOUT|SESSION_TERMINATE|OTHERCONN_DELINK)\b/)?.[1];
  const isFail = /LOGIN_FAILED|error|fail|deny|block/i.test(line);
  // The native header: ` MM/DD/YYYY:HH:MM:SS GMT <host> <n>-PPE-<n> : <partition> <module> <event> … : <body>`.
  // It was ignored, so every NetScaler event was stamped with the moment it
  // was parsed and carried no host. (An appliance set to log in local time
  // writes no zone; that reads as UTC, like every zoneless vendor time here.)
  const hd = line.match(/(\d{2})\/(\d{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+GMT)?\s+(\S+)\s+\d+-PPE-\d+\s+:/);
  const body = line.match(/\d+-PPE-\d+\s+:\s+(.+)$/)?.[1];
  return {
    timestamp: hd ? new Date(Date.UTC(+hd[3], +hd[1] - 1, +hd[2], +hd[4], +hd[5], +hd[6])) : new Date(),
    source: "citrix-adc",
    ...(hd ? { hostname: hd[7] } : {}),
    level: /APPFW.*violation|error|fail|deny|block|LOGIN_FAILED/i.test(line) ? "warn" : "info",
    category: module === "APPFW" ? "waf"
            : module === "SSLVPN" ? "vpn"
            : module === "AAATM" || module === "AAA" ? "authentication"
            : "loadbalancer",
    message: (body ?? line).slice(0, 600),
    sourceIp: safeIp(line.match(/Client_ip\s+([0-9a-fA-F.:]+)/i)?.[1] ?? extractIPs(line)[0]),
    user: safeUser(line.match(/\bUser\s+(\S+)/i)?.[1] ?? line.match(/\bContext\s+(\S+?)(?:@|\s|$)/i)?.[1]),
    action: evt ? (evt === "LOGIN_FAILED" ? "login_failed" : evt.toLowerCase()) : (isFail ? "deny" : undefined),
    rawLine: line, parserUsed: "citrix-adc",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 60. FreeRADIUS / NPS (syslog / detail file)
// ══════════════════════════════════════════════════════════════════════════════

/**
 * The user out of radiusd's bracket. radiusd writes `[<user>/<second part>]`,
 * where the second part is how the request was authenticated or, with
 * `log { auth_badpass = yes }`, THE PASSWORD THE USER TYPED:
 *
 *   Login incorrect (mschap: …): [jmiller/<via Auth-Type = eap>] (from client …)
 *   Login incorrect: [jmiller/Summer2026!] (from client …)
 *   Login OK: [host/FIN-LT-0142.corp.example.org/<via Auth-Type = eap>] (…)
 *
 * The whole bracket was taken as the user, so every 802.1X login was filed
 * under a name ending "/<via Auth-Type = eap>" — one identity per method, none
 * matching the directory — and a mistyped password became part of a user name,
 * searchable by anyone who can read events. Only the user is kept. A machine
 * account's own slash (host/…) survives because the cut is made at the LAST
 * separator, or at "/<" when the second part is one of radiusd's markers.
 */
function radiusdBracketUser(inner: string | undefined): string | undefined {
  if (!inner) return undefined;
  const marker = inner.indexOf("/<");
  if (marker > 0) return inner.slice(0, marker);
  const last = inner.lastIndexOf("/");
  return last > 0 ? inner.slice(0, last) : inner;
}

export function parseRADIUS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/radius|RADIUS|Auth-Type|Acct-Status|Access-Accept|Access-Reject|NAS-IP|Calling-Station/i.test(line)) return null;
  // ClearPass IS a RADIUS server, so it trips `NAS-IP` and this generic reader
  // claimed it — but ClearPass states its verdict as `Auth.Status=Deny`, which
  // matches none of the rejection spellings below, so a DENIED 802.1X
  // authentication was filed at level info with the raw line as its message.
  // Its own parser sits later in the chain and would have read the status, the
  // client MAC and the failure reason; a vendor's own marker wins.
  if (/\bclearpass\b/i.test(line)) return null;
  // Other RADIUS servers word a rejection differently too; `Deny`/`Denied`/
  // `Rejected` are all standard and none were recognised.
  const isReject = /Access-Reject|Login incorrect|Auth-Type.*Reject|failed|\bAuth[._-]?Status\s*[=:]\s*(?:Deny|Denied|Reject)/i.test(line);
  const isAccept = /Access-Accept|Login OK|Authentication succeeded|Passed-Authentication/i.test(line);
  return {
    timestamp: new Date(), source: "radius",
    level: isReject ? "warn" : "info", category: "authentication",
    message: line,
    sourceIp: safeIp(line.match(/NAS-IP-Address\s*=?\s*([^\s,;]+)/i)?.[1] || line.match(/Calling-Station-Id\s*=?\s*([^\s,;]+)/i)?.[1] || extractIPs(line)[0]),
    // FreeRADIUS radiusd syslog puts the user in brackets:
    //   'Login OK: [kmartin] (from client wlc01 port 0 ...)'
    // ISE/ClearPass RADIUS events use UserName=/user= kv fields.
    // Only the FIRST of the three went through `safeUser`; the two fallbacks
    // bypassed it, so they were exempt from both the placeholder filter (a
    // `Login incorrect: [-]` would be filed as a user named "-") and from
    // backslash normalisation. Wrap the whole chain, not its first branch.
    user: safeUser(line.match(/User-Name\s*=?\s*"?([^",\s]+)/)?.[1]
       ?? radiusdBracketUser(line.match(/Login (?:OK|incorrect)[^[]*\[([^\]]+)\]/i)?.[1])
       ?? line.match(/\buser(?:name)?=([^\s,;]+)/i)?.[1]),
    action: isReject ? "login_failed" : isAccept ? "login_success" : undefined,
    rawLine: line, parserUsed: "radius",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 61-62. OpenVPN / WireGuard (syslog)
// ══════════════════════════════════════════════════════════════════════════════

export function parseOpenVPN(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Match either the explicit "openvpn" tag or OpenVPN's distinctive on-wire
  // log syntax: "TLS: Initial packet from [AF_INET]ip:port", "MULTI:" client
  // events, "VERIFY OK/ERROR" CN events, "AUTH_FAILED" username errors, or
  // the "user/ip:port" prefix that openvpn-server stamps each line with.
  if (!/openvpn|ovpn-/i.test(line)
      && !/\bTLS:\s+Initial packet from\b/i.test(line)
      && !/\[AF_INET\d?\]/i.test(line)
      && !/\bMULTI: (?:new connection|primary virtual IP|Learn:)/i.test(line)
      && !/\bAUTH_FAILED\b/.test(line)
      && !/\bVERIFY (?:OK|ERROR)\b.*\bCN=/.test(line)
      && !/\bAUTH-PAM\b/.test(line)
      && !/\bTLS Auth Error\b/i.test(line)
      && !/Auth Username\/Password verification failed/i.test(line)
      // `TLS Error: TLS handshake failed` is a DIFFERENT message from `TLS Auth
      // Error`, and it is the one an OpenVPN server writes most when a client
      // cannot get in. The per-client prefix is what the comment above has
      // always promised and nothing implemented.
      && !/\bTLS Error:\s/.test(line)
      && !_OPENVPN_CLIENT_PREFIX.test(line)) return null;
  const isFailed = /AUTH_FAILED|TLS (?:Auth )?Error|Connection reset|VERIFY ERROR|verification failed|failed to authenticate/i.test(line);
  // OpenVPN's default log stamp is ctime-style WITH the year on the end:
  //   "Fri Aug  8 14:22:31 2026 203.0.113.99:51820 SENT CONTROL ..."
  // Nothing downstream reads that shape, so every event filed at ingest time.
  const ct = line.match(/^(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat)\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\b/);
  const ctMs = ct ? Date.UTC(+ct[6], "JanFebMarAprMayJunJulAugSepOctNovDec".indexOf(ct[1]) / 3, +ct[2], +ct[3], +ct[4], +ct[5]) : NaN;
  return {
    timestamp: isNaN(ctMs) ? new Date() : vendorTime(ctMs), source: "openvpn",
    level: isFailed ? "warn" : "info", category: "vpn",
    message: line, sourceIp: safeIp(extractIPs(line)[0]),
    user: safeUser(line.match(/(?:VERIFY OK|AUTH_FAILED|client-instance).*?CN=([^,\s]+)/)?.[1])
       ?? line.match(/\d{1,3}(?:\.\d{1,3}){3}:\d+\s+\[([^\]]+)\]/)?.[1]
       ?? line.match(/^\s*\w+\s+\w+\s+\d+\s+[\d:]+\s+\d+\s+([A-Za-z0-9_.-]+)\/\d+\.\d+\.\d+\.\d+:\d+/)?.[1]
       // AUTH-PAM is the shape that carries the REJECTED username, quoted:
       //   "AUTH-PAM: BACKGROUND: user 'jdoe' failed to authenticate"
       // Without it the one line that proves who was targeted arrived anonymous,
       // so VPN credential-stuffing could not be counted per account.
       ?? line.match(/\buser\s+'([^']+)'/i)?.[1]
       // "SENT CONTROL [amcguire]: 'AUTH_FAILED'" — the reply naming the account
       ?? line.match(/\bCONTROL \[([^\]]+)\]/)?.[1]
       // TWO SPELLINGS THAT RESOLVED NOTHING, both measured on a real line:
       //   <13>Oct  8 09:02:00 vpn1 openvpn[2211]: jdoe/185.220.101.45:51234 TLS:
       //     Username/Password authentication succeeded for username 'jdoe'
       // resolved NO user. The client-instance prefix `<name>/<ip>:<port>` was read
       // only after OpenVPN's ctime stamp, so the SYSLOG-relayed form — which is how
       // most estates ship it — matched nothing; and `username 'x'`, which is what the
       // auth plugin writes on SUCCESS, was not read at all because the existing
       // clause required `user 'x'` with a space and this says "username".
       // A successful VPN login that names nobody cannot be grouped, attributed, or
       // counted per account.
       ?? line.match(/\bopenvpn(?:\[\d+\])?:\s*([A-Za-z0-9_.@-]{1,64})\/\d{1,3}(?:\.\d{1,3}){3}:\d+/i)?.[1]
       ?? line.match(/\busername\s+'([^']{1,64})'/i)?.[1],
    action: isFailed ? "auth_failed"
      : /Peer Connection Initiated/i.test(line) ? "connected"
      : /SIGTERM|client-disconnect|connection terminated/i.test(line) ? "disconnected"
      : undefined,
    rawLine: line, parserUsed: "openvpn",
  };
}

export function parseWireGuard(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/wireguard|wg\d/i.test(line)) return null;
  return {
    timestamp: new Date(), source: "wireguard",
    level: /error|handshake.*fail|invalid handshake/i.test(line) ? "warn" : "info", category: "vpn",
    message: line, sourceIp: safeIp(extractIPs(line)[0]),
    action: /invalid handshake|handshake.*fail/i.test(line) ? "fail" : undefined,
    rawLine: line, parserUsed: "wireguard",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 63. ModSecurity WAF
// ══════════════════════════════════════════════════════════════════════════════

export function parseModSecurity(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/ModSecurity|modsec|SecRule/i.test(line) && !/\[id "?\d+"\]/.test(line)) return null;
  const ruleId = line.match(/\[id\s+"?(\d+)"?\]/)?.[1];
  const severity = line.match(/\[severity\s+"?(\w+)"?\]/)?.[1];
  const msg = line.match(/\[msg\s+"([^"]+)"\]/)?.[1];
  // Apache error-log form is '[client 1.2.3.4:44231]' — strip the client
  // source port off the IPv4 so sourceIp stays a bare address.
  const rawClient = line.match(/\[client\s+([^\]\s]+)\]/)?.[1];
  const clientIp = rawClient?.replace(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/, "$1");
  // 'Access denied with code NNN' is the engine's enforcement verdict;
  // 'ModSecurity: Warning' means detection-only.
  const modsecAction = /Access denied/i.test(line) ? "denied"
    : /ModSecurity:\s*Warning/i.test(line) ? "detected"
    : undefined;

  return {
    timestamp: new Date(), source: "modsecurity",
    level: /CRITICAL|EMERGENCY/i.test(severity || "") ? "error" : "warn", category: "waf",
    message: msg || `ModSecurity rule ${ruleId || ""}`, sourceIp: safeIp(clientIp || extractIPs(line)[0]),
    action: modsecAction,
    rawLine: line, parserUsed: "modsecurity",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 64. Imperva WAF (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseImperva(obj: any): NormalizedLog | null {
  if (!obj.src && !obj.alert && !obj.act) return null;
  if (!obj.sip && !obj.dip) return null;
  return {
    timestamp: obj.start ? vendorTime(parseInt(obj.start)) : new Date(),
    source: "imperva", level: obj.act === "blocked" || obj.cat === "alert" ? "warn" : "info", category: "waf",
    message: `${obj.act || ""} ${obj.cs9 || obj.fileType || ""} ${obj.alert || ""}`,
    sourceIp: safeIp(obj.sip || obj.src), destinationIp: safeIp(obj.dip), action: obj.act,
    rawLine: JSON.stringify(obj), parserUsed: "imperva",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 65. Akamai WAF (JSON)
// ══════════════════════════════════════════════════════════════════════════════


/**
 * Akamai Kona SIEM encodes attackData's parallel rule fields as base64 more
 * often than not, and sends them as delimited STRINGS rather than the
 * array-of-objects shape the legacy connector used. Decode when the result is
 * printable; otherwise return the value untouched — a value that will not
 * decode is still better in the message than nothing.
 */
export function _akamaiB64(v: unknown): string {
  if (typeof v !== "string" || !v) return "";
  // The SIEM API URL-encodes the value after joining the per-rule base64
  // strings with ";" (`YWxlcnQ%3d%3bZGVueQ%3d%3d`). Each part carries its own
  // padding, so the parts are decoded one at a time: stripping the ";" and
  // decoding the run stopped at the first "=" and kept only the first rule.
  if (/%3[bd]/i.test(v)) { try { v = decodeURIComponent(v); } catch { /* keep as sent */ } }
  const sv = v as string;
  if (!/^[A-Za-z0-9+/=;_-]+$/.test(sv)) return sv;
  try {
    const parts = sv.split(";").filter(Boolean).map((p) => Buffer.from(p.replace(/[_-]/g, ""), "base64").toString("utf8"));
    const out = parts.join(";");
    return /^[\x20-\x7e\s]+$/.test(out) && out.trim() ? out : sv;
  } catch { return sv; }
}
export function _akamaiRuleText(ad: any): string {
  if (!ad || typeof ad !== "object") return "";
  const msgs = _akamaiB64(ad.ruleMessages);
  return msgs ? msgs.split(/[;\n]/).filter(Boolean).slice(0, 3).join(" ") : "";
}
export function _akamaiTagText(ad: any): string {
  if (!ad || typeof ad !== "object") return "";
  const tags = _akamaiB64(ad.ruleTags);
  return tags ? tags.split(/[;\n]/).filter(Boolean).slice(0, 3).join(",") : "";
}

export function parseAkamai(obj: any): NormalizedLog | null {
  // attackData / httpMessage / geo must be Akamai-shaped objects
  // (with rules, method, path, etc.) — bare scalars in those fields
  // matched generic test JSON.
  const hasAttack = typeof obj.attackData === "object" && obj.attackData !== null
    && (obj.attackData.rules || obj.attackData.policyId || obj.attackData.configId);
  const hasHttp = typeof obj.httpMessage === "object" && obj.httpMessage !== null
    && (obj.httpMessage.method || obj.httpMessage.path || obj.httpMessage.clientIp);
  const hasGeo = typeof obj.geo === "object" && obj.geo !== null
    && (obj.geo.ip || obj.geo.country);
  if (!hasAttack && !hasHttp && !hasGeo) return null;
  return {
    // `httpMessage.start` is a STRING of epoch seconds ("1751465000"), and
    // `new Date(str)` parses that as a date-string and returns Invalid Date —
    // so a Kona WAF block carried no usable time at all.
    // Stump Industries, LLC
    timestamp: _flexibleEventTime(obj.httpMessage?.start) ?? new Date(),
    source: "akamai", level: obj.attackData ? "warn" : "info", category: "waf",
    // `attackData.rules` is only an ARRAY OF OBJECTS in the legacy shape. Kona
    // SIEM sends rules / ruleMessages / ruleActions / ruleTags as PARALLEL
    // strings, frequently base64-encoded — so `rules?.[0]?.ruleMessage` was
    // undefined and an "SQL Injection Attack" block came through as the message
    // " POST /login": no rule, no reason, no host, no status. The WAF's own
    // verdict text is the entire value of a WAF feed.
    message: (`${_akamaiRuleText(obj.attackData) || obj.attackData?.rules?.[0]?.ruleMessage || ""} `
      + `${obj.httpMessage?.method || ""} ${obj.httpMessage?.host || ""}${obj.httpMessage?.path || ""}`
      + (obj.httpMessage?.status !== undefined ? ` status=${obj.httpMessage.status}` : "")
      + (_akamaiTagText(obj.attackData) ? ` tags=${_akamaiTagText(obj.attackData)}` : "")).trim(),
    // Kona SIEM puts the client address in attackData.clientIP (capital IP).
    sourceIp: safeIp(obj.attackData?.clientIP || obj.httpMessage?.clientIp || obj.geo?.ip),
    port: safePort(obj.httpMessage?.port),
    // ruleActions is a PARALLEL ARRAY in the decoded shape Akamai's own SIEM /
    // Splunk connectors emit. Take the most severe verdict present rather than
    // handing an array to a string field.
    action: (() => {
      const ra = obj.attackData?.ruleActions;
      const list = Array.isArray(ra) ? ra.map((x: any) => String(x)) : ra ? [String(ra)] : [];
      if (list.some(v => /deny|block/i.test(v))) return "deny";
      // Off the wire the SIEM API sends ONE string: each rule's action
      // base64-encoded and the list joined with ";" — `"ZGVueQ=="` is "deny".
      // Only the decoded array shape was read, so the verdict column of a
      // blocked request held the base64 text and no rule keyed on a block saw it.
      const decoded = typeof ra === "string" ? (_akamaiB64(ra) || ra).split(/[;\n]/).filter(Boolean) : list;
      if (decoded.some(v => /deny|block/i.test(v))) return "deny";
      if (decoded.length) return decoded[0];
      return obj.attackData ? "blocked" : "allowed";
    })(),
    rawLine: JSON.stringify(obj), parserUsed: "akamai",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 66. VMware vSphere / ESXi (syslog)
// ══════════════════════════════════════════════════════════════════════════════

export function parseVMware(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/vmware|vpxd|hostd|vmkernel|vobd|fdm|esxi|vcenter|\besxcli\b|vim-cmd|vmkfstools/i.test(line)) return null;
  const syslogHost = line.match(/^\d{4}-\d{2}-\d{2}T[\d:.]+Z?\s+(\S+)\s/)?.[1];
  // ESXi shell audit: "shell[48213]: [amcguire]: esxcli system settings ..." —
  // an interactive command on a hypervisor. This fell all the way to `raw`,
  // which is exactly the stream ESXi-targeting ransomware shows up in first.
  const shellM = line.match(/\bshell\[\d+\]:\s+\[([^\]]+)\]:\s+(.+)$/);
  if (shellM) {
    return {
      timestamp: new Date(), source: "vmware",
      level: "warn", category: "hypervisor",
      message: `ESXi shell (${shellM[1]}): ${shellM[2]}`.substring(0, 400),
      hostname: syslogHost,
      user: safeUser(shellM[1]),
      action: "exec",
      rawLine: line, parserUsed: "vmware",
    };
  }
  // "User CORP\\amcguire@203.0.113.99 logged in ..." — the old parser never
  // split this, so the user field carried the IP glued on and sourceIp was empty.
  const userAt = line.match(/\bUser\s+(\S+?)@(\d{1,3}(?:\.\d{1,3}){3})/i);
  // …and it only ever split the SUCCESSFUL shape, which is backwards. `User
  // CORP\a@203.0.113.99 logged in` gave up its IP; hostd's rejections did not:
  //
  //   Cannot login root@203.0.113.7
  //   Rejected password for user root from 203.0.113.7
  //   vim.fault.NoPermission … for user CORP\svc_monitor from 10.0.0.42
  //
  // all parsed with sourceIp EMPTY. The address matters most when the login is
  // refused, and the consequence was not cosmetic: `vSphere/ESXi Unauthorized
  // Management API Access` groups by source IP at threshold 3, so with no
  // sourceIp on any rejection the count could never form a group and the rule
  // could not fire at all — measured, on a line its own conditions match.
  //
  // `from <ip>` and a bare `<principal>@<ip>` are both read now. The alternation
  // is ordered so `administrator@vsphere.local from 203.0.113.7` yields the
  // address and not the domain, and userAt still wins when it matched, so the
  // user/IP pairing above is unchanged.
  const clientIp = userAt?.[2]
    ?? line.match(/(?:\bfrom|@)\s*(\d{1,3}(?:\.\d{1,3}){3})\b/i)?.[1];
  // vobd audit events: enabling SSH/shell on a host is a state change an
  // attacker makes — it filed at info with no action.
  const vobdAudit = line.match(/\[(esx\.audit\.[\w.]+)\]/)?.[1];
  const auditRisky = /ssh\.enabled|shell\.enabled|account|dcui|lockdown\.disabled/i.test(vobdAudit ?? "");
  // ── vpxd event records ─────────────────────────────────────────────────────
  // vCenter writes its audit trail as a bracketed sequence:
  //   Event [id] [seq] [time] [vim.event.<Type>] [severity] [principal]
  //   [object] [chain] [description]
  // None of it was read. `message` was the RAW LINE, so the event type, the
  // principal who acted and the object acted on were reachable only by eye, and
  // `user` stayed empty unless the line happened to match the "User x@ip logged
  // in" shape. A PermissionAddedEvent granting the Administrator role to a
  // service account therefore arrived at `info` with no actor at all — on the
  // control plane for every virtual machine in the estate.
  const vimEvent = line.match(/\[(vim\.event\.[\w.]+)\]/)?.[1];
  let vimSeverity: string | undefined, vimUser: string | undefined,
      vimObject: string | undefined, vimDesc: string | undefined;
  if (vimEvent) {
    const after = line.slice(line.indexOf(`[${vimEvent}]`) + vimEvent.length + 2);
    // Bounded: a vpxd line has a handful of bracket groups, never hundreds.
    const groups = [...after.matchAll(/\[([^\]]{0,500})\]/g)].slice(0, 8).map((m) => m[1]);
    vimSeverity = groups[0];
    vimUser = groups[1] && groups[1] !== "" ? groups[1] : undefined;
    vimObject = groups[2] && groups[2] !== "" ? groups[2] : undefined;
    // The description is the last group and the only one that is a sentence.
    vimDesc = groups.length ? groups[groups.length - 1] : undefined;
    if (vimDesc === vimObject || vimDesc === vimUser) vimDesc = undefined;
  }
  // Permission, role and user-management events are the ones that change who
  // can do what to the estate — the same reasoning as `auditRisky` above.
  const vimRisky = /Permission|Role|User(?:Assigned|Unassigned|Password|Account)|Admin/i.test(vimEvent ?? "");
  return {
    timestamp: new Date(), source: "vmware",
    level: /error|fail|critical|alert/i.test(vimSeverity ?? line) ? "error"
      : /warn/i.test(vimSeverity ?? line) || auditRisky || vimRisky ? "warn" : "info",
    category: /vpxd|vcenter/i.test(line) ? "virtualization" : "hypervisor",
    message: vimEvent
      ? [vimEvent.replace(/^vim\.event\./, ""),
         vimUser ? `by ${vimUser}` : "",
         vimObject ? `on ${vimObject}` : "",
         vimDesc ? `— ${vimDesc.slice(0, 300)}` : ""].filter(Boolean).join(" ")
      : line,
    hostname: syslogHost ?? line.match(/\b(esxi\S+|vcenter\S+)/i)?.[0],
    sourceIp: safeIp(clientIp),
    user: safeUser(userAt?.[1] ?? vimUser),
    action: userAt && /logged in/i.test(line) ? "login"
      : auditRisky || vimRisky ? "modify"
      : vimEvent ? (/^vim\.event\.(?:BadUsernameSessionEvent|NoAccessUserEvent)$/.test(vimEvent) ? "login_failed" : vimEvent.replace(/^vim\.event\./, "").slice(0, 64)) : undefined,
    fields: {
      ...(vimEvent ? { operation: vimEvent.replace(/^vim\.event\./, "").slice(0, 64) } : {}),
      ...(vimObject ? { targetObject: vimObject.slice(0, 200) } : {}),
    },
    rawLine: line, parserUsed: "vmware",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 67. Nginx Error Log
// ══════════════════════════════════════════════════════════════════════════════

export function parseNginxError(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // 2026/03/20 08:15:22 [error] 1234#0: *5678 message, client: 10.0.0.1, server: ..., request: "..."
  const m = line.match(/^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+\d+#\d+:\s+\*?\d*\s*(.*)/);
  if (!m) return null;
  const clientIp = m[3].match(/client:\s+(\S+)/)?.[1]?.replace(/,$/, "");
  return {
    timestamp: vendorTime(m[1].replace(/\//g, "-")), source: "nginx",
    level: normalizeLevel(m[2]), category: "web",
    message: m[3], sourceIp: safeIp(clientIp),
    rawLine: line, parserUsed: "nginx-error",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Apache httpd error log
//   '[<DAY MMM DD HH:MM:SS.fff YYYY>] [<module>:<level>] [pid N:tid M]
//    [client <ip>:<port>] <code>: <message>'
// Frequently the first hit on a probe ('AH01617: authentication failure …').
// ══════════════════════════════════════════════════════════════════════════════
export function parseApacheError(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/^\[(\w{3}\s+\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4})\]\s+\[(?:[\w.]+:)?(\w+)\]\s+\[pid\s+(\d+)(?::tid\s+\d+)?\](?:\s+\[client\s+(\S+?)\])?\s+(.*)/);
  if (!m) return null;
  const ts = m[1];
  const lvl = m[2];
  const clientToken = m[4];
  const body = m[5];
  let clientIp: string | undefined;
  if (clientToken) {
    const stripped = clientToken.replace(/[\[\],]/g, "");
    clientIp = stripped.split(":")[0];
  }
  const userM = body.match(/user\s+(\S+?):/i);
  return {
    timestamp: vendorTime(ts),
    source: "apache",
    level: normalizeLevel(lvl),
    category: "web",
    message: body.substring(0, 400),
    sourceIp: safeIp(clientIp ?? extractIPs(body)[0]),
    user: safeUser(userM?.[1]),
    rawLine: line,
    parserUsed: "apache-error",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// AWS Elastic Load Balancer (Application LB / Classic LB) access log
//   '<type> <ts> <elb> <client>:<port> <target>:<port> <req_time> <target_time>
//    <resp_time> <elb_code> <target_code> <recv_bytes> <sent_bytes>
//    "<method> <url> <proto>" "<ua>" <cipher> <tls> <target_group_arn> ...'
// Classic LB omits the leading <type> token; ALB includes 'http'/'https'/'h2'.
// ══════════════════════════════════════════════════════════════════════════════
export function parseAwsELBAccess(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Look for the distinctive "<ip>:<port> <ip>:<port>" client/target pair
  // followed by three latency floats and two status codes.
  const m = line.match(/(?:^|\s)(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+(\d{1,3}(?:\.\d{1,3}){3}|-):(\d+|-)\s+([\d.\-]+)\s+([\d.\-]+)\s+([\d.\-]+)\s+(\d{3}|-)\s+(\d{3}|-)\s+\d+\s+\d+\s+"([A-Z]+)\s+(\S+)\s+\S+"/);
  if (!m) return null;
  // Need at least one of: ALB type prefix, ELB ARN, the ALB-style signature
  // suite at the tail, or the classic-ELB leading '<ISO ts> <elb-name>'
  // envelope. Otherwise the regex is too loose.
  if (!/(?:^|\s)(?:http|https|h2|ws|wss)\s/.test(line)
      && !/arn:aws:elasticloadbalancing/.test(line)
      && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[.\d]*Z\s+\S+\s+\d{1,3}(?:\.\d{1,3}){3}:\d+\s/.test(line)) return null;
  const tsM = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[.\d]*Z)\s/);
  const elbCode = parseInt(m[8], 10);
  const target = m[3] === "-" ? undefined : m[3];
  return {
    timestamp: tsM ? vendorTime(tsM[1]) : new Date(),
    source: "aws-elb",
    level: !Number.isFinite(elbCode) ? "info" : elbCode >= 500 ? "error" : elbCode >= 400 ? "warn" : "info",
    category: "web",
    message: `${m[10]} ${m[11]} → ${m[8]}`,
    sourceIp: safeIp(m[1]),
    // `m[2]` is the CLIENT's port — the ephemeral number the browser picked —
    // and `m[4]` is the target's, which is the service. Filing the ephemeral one
    // meant every ALB and Classic ELB record reported a random high port as
    // though it were the thing being served: port=52134 on a request to :443.
    // Worse than empty, because it looks populated — a port-based pivot or rule
    // gets a confident wrong answer, and no two requests agree. The FTD parser
    // in this tree already states the rule: "Destination port only — SrcPort is
    // the ephemeral client port, and the service port is what every detection
    // rule pivots on."
    port: safePort(m[4] === "-" ? undefined : m[4]),
    destinationIp: safeIp(target),
    protocol: "http",
    action: Number.isFinite(elbCode) && elbCode >= 400 ? "deny" : "allow",
    fields: {
      ...(Number.isFinite(elbCode) ? { statusCode: String(elbCode) } : {}),
      ...(m[2] ? { sourcePort: m[2] } : {}),
    },
    rawLine: line,
    parserUsed: "aws-elb",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// macOS Unified Log (os_log / log show output)
//   2024-01-01 10:00:00.123456+0000  hostname  process[pid]  <level>  message
// ══════════════════════════════════════════════════════════════════════════════
export function parseMacOsUnifiedLog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `log show` / log stream columnar output:
  //   <ts> 0x<thread> Default|Info|Debug|Error|Fault 0x<activity> <pid> <ttl> process: (framework) [subsystem] body
  // The old fallback put the 0x-thread id into hostname and never read the
  // type column, so an Error-type XProtect malware detection filed at info.
  const ls = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+[+-]\d{4})\s+0x[0-9a-f]+\s+(Default|Info|Debug|Error|Fault)\s+0x[0-9a-f]+\s+\d+\s+\d+\s+([\w.-]+):\s+(.*)/);
  if (ls) {
    const body = ls[4];
    const isMalware = /detected malware|XProtect.*malware|MRT.*remediat/i.test(body);
    const quotedUser = body.match(/\buser\s+'([^']+)'/i)?.[1] ?? body.match(/\buser\s+([A-Za-z_][\w.-]*)/i)?.[1];
    return {
      timestamp: vendorTime(ls[1].replace(" ", "T")),
      source: "macos",
      level: isMalware ? "error" : /^(Error|Fault)$/.test(ls[2]) || /authentication failed|invalid credentials/i.test(body) ? "warn" : "info",
      category: isMalware ? "antivirus" : "endpoint",
      message: `${ls[3]}: ${body}`.substring(0, 400),
      application: ls[3],
      sourceIp: safeIp(extractIPs(body)[0]),
      port: safePort(body.match(/\bport\s+(\d{1,5})\b/)?.[1]),
      user: safeUser(quotedUser),
      action: isMalware ? (body.match(/remediation:\s*(\w+)/i)?.[1]?.toLowerCase() ?? "detect") : undefined,
      rawLine: line,
      parserUsed: "macos-unified-log",
    };
  }
  const m = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+[+-]\d{4})\s+(\S+)\s+(\S+)\s+<(\w+)>\s+(.*)/);
  if (!m) {
    // Fallback: simpler format without level tag
    const m2 = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+[+-]\d{4})\s+(\S+)\s+(.+)/);
    if (!m2) return null;
    const body2 = m2[3];
    return {
      timestamp: vendorTime(m2[1].replace(" ", "T")),
      source: "macos",
      level: /^Error\b|\bFailed\b/i.test(body2) ? "warn" : "info",
      category: "endpoint",
      message: body2.substring(0, 400),
      hostname: m2[2],
      // sshd/authd messages: 'Connection from <ip> port <n>' /
      // 'Failed to authenticate user <name>'.
      sourceIp: safeIp(extractIPs(body2)[0]),
      port: safePort(body2.match(/\bport\s+(\d{1,5})\b/)?.[1]),
      user: safeUser(body2.match(/\buser\s+([A-Za-z_][\w.-]*)/)?.[1]),
      rawLine: line,
      parserUsed: "macos-unified-log",
    };
  }
  return {
    timestamp: vendorTime(m[1].replace(" ", "T")),
    source: "macos",
    level: normalizeLevel(m[4]),
    category: "endpoint",
    message: m[5].substring(0, 400),
    hostname: m[2],
    sourceIp: safeIp(extractIPs(m[5])[0]),
    port: safePort(m[5].match(/\bport\s+(\d{1,5})\b/)?.[1]),
    user: safeUser(m[5].match(/\buser\s+([A-Za-z_][\w.-]*)/)?.[1]),
    rawLine: line,
    parserUsed: "macos-unified-log",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Google Santa (macOS binary authorization) pipe-delimited santad log
//   [ts] I santad: action=EXEC|decision=DENY|reason=BINARY|sha256=...|path=...|user=...
//   The kv-generic fallback split on spaces, so every value kept its trailing
//   pipe ("user=amcguire|") and a DENY was indistinguishable from an ALLOW.
// ══════════════════════════════════════════════════════════════════════════════
export function parseSanta(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsantad?:\s/.test(line) || !/\bdecision=/.test(line)) return null;
  const kv: Record<string, string> = {};
  for (const part of (line.split(/santad?:\s+/)[1] ?? "").split("|")) {
    const eq = part.indexOf("=");
    if (eq > 0) kv[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
  }
  const deny = /^DENY/i.test(kv.decision ?? "");
  const ts = line.match(/^\[(\d{4}-\d{2}-\d{2}T[0-9:.]+Z?)\]/)?.[1];
  return {
    timestamp: ts ? vendorTime(ts) : new Date(),
    source: "santa",
    level: deny ? "warn" : "info",
    category: "endpoint",
    // Santa's whole record is "this binary was allowed or denied, and here is
    // its digest". The digest never reached the message, so the one field that
    // identifies WHICH binary — the IOC an analyst pivots on and the thing
    // "Known Malware Hash Executed" matches — was invisible to every rule.
    message: `Santa ${kv.action ?? "EXEC"} ${kv.decision ?? ""}${kv.reason ? ` (${kv.reason})` : ""}: ${kv.path ?? ""}${kv.args ? ` ${kv.args}` : ""}${kv.sha256 ? ` sha256=${kv.sha256}` : ""}`.substring(0, 400),
    user: safeUser(kv.user),
    application: kv.path,
    action: deny ? "block" : "allow",
    iocs: kv.sha256 ? [`sha256:${kv.sha256.toLowerCase()}`] : undefined,
    rawLine: line,
    parserUsed: "santa",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Munki managedsoftwareupdate (macOS software deployment)
//   "managedsoftwareupdate[812]: Install of Cisco-Secure-Client-5.1.4.113: FAILED with return code: 1"
//   The BSD catch parsed the VERSION NUMBER as a source IP (5.1.4.113) and
//   filed the failure at info.
// ══════════════════════════════════════════════════════════════════════════════
export function parseMunki(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/managedsoftwareupdate\[\d+\]:\s+(.*)$/);
  if (!m) return null;
  const body = m[1];
  const failed = /\bFAILED\b|\berror\b/i.test(body);
  const pkg = body.match(/Install of ([^:]+):/)?.[1];
  const bsdTs = line.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s/);
  return {
    timestamp: (bsdTs ? _parseRfc3164Utc(bsdTs[1]) : null) ?? new Date(),
    source: "munki",
    level: failed ? "warn" : "info",
    category: "endpoint",
    message: body.substring(0, 400),
    hostname: bsdTs ? line.split(/\s+/)[3] : undefined,
    application: pkg,
    action: failed ? "fail" : undefined,
    rawLine: line,
    parserUsed: "munki",
  };
}





// ══════════════════════════════════════════════════════════════════════════════
// 70. Elasticsearch Audit Log (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseElasticsearchAudit(obj: any): NormalizedLog | null {
  // Bare 'audit' (a string field) matches generic '{audit:"login"}' JSON.
  // Elasticsearch's audit envelope is an OBJECT (obj.audit.layer / .type)
  // or carries node/cluster keys.
  // Real Elasticsearch audit always carries BOTH a layer / transport
  // identifier AND a type (it's a structured event envelope). Bare
  // audit.type matches generic { audit:{ type:"login" } } JSON.
  const audit = obj.audit;
  const hasEsAuditEnvelope = typeof audit === "object" && audit !== null
    && (audit.layer || audit.transport)
    && audit.type;
  if (
    !hasEsAuditEnvelope && !obj.elasticsearch
    && !obj["node.name"] && !obj["cluster.name"] && !obj["node.id"]
    && !(typeof obj.event?.type === "string" && (obj.url?.path || obj.request?.id || obj["@metadata"]?.beat === "filebeat"))
  ) return null;
  // The gate admits the doc on `node.name` — a FLAT DOTTED key — and then the
  // emission read NESTED paths. But flat dotted keys are the only shape
  // <cluster>_audit.json is written in, so every real Elasticsearch audit record
  // normalized to the message "  " with no user, no source IP, no action and
  // level info: a password spray, an access_denied, and an access_granted on a
  // PII index were indistinguishable blanks. And because parserUsed was still
  // "elasticsearch", parser-health counted them as successfully parsed. Read both
  // shapes, flat first — that is what the product actually emits.
  const evtType = obj["event.action"] || obj["event.type"] || obj.event?.action || obj.event?.type || "";
  const esUser = obj["user.name"] || obj["user.run_as.name"] || obj.user?.name;
  // origin.address is host:port, not a bare address.
  const origin = obj["origin.address"] || obj.origin?.address || obj["source.ip"] || obj.source?.ip;
  const originIp = typeof origin === "string" ? origin.replace(/:\d+$/, "") : origin;
  const path = obj["url.path"] || obj.url?.path || obj.request?.id;
  const esAction = obj.action || obj["action"];
  const indices = obj.indices ?? obj["indices"];
  const realm = obj["user.realm"] || obj.user?.realm;
  const failed = /authentication_failed|access_denied|tampered|realm_authentication_failed/i.test(String(evtType));
  return {
    timestamp: obj["@timestamp"] ? vendorTime(obj["@timestamp"]) : new Date(),
    source: "elasticsearch", level: failed ? "warn" : "info",
    category: /authentication/i.test(String(evtType)) ? "authentication" : "database",
    message: [String(evtType),
              esUser ? `user=${esUser}` : "",
              realm ? `realm=${realm}` : "",
              esAction ? `action=${esAction}` : "",
              Array.isArray(indices) && indices.length ? `indices=${indices.slice(0, 5).join(",")}` : "",
              path ? String(path) : ""].filter(Boolean).join(" ").substring(0, 400),
    sourceIp: safeIp(originIp), user: safeUser(esUser),
    // access_denied vs access_granted is the whole point of an audit trail, and
    // neither ever reached `action`.
    action: evtType ? String(evtType) : undefined,
    fields: {
      ...(esAction ? { requestAction: String(esAction).slice(0, 200) } : {}),
      ...(Array.isArray(indices) && indices.length ? { targetObject: indices.slice(0, 10).join(",").slice(0, 300) } : {}),
      outcome: failed ? "failure" : "success",
    },
    rawLine: JSON.stringify(obj), parserUsed: "elasticsearch",
  };
}



// ══════════════════════════════════════════════════════════════════════════════
// 73. Trend Micro Deep Security / Vision One (JSON/CEF)
// ══════════════════════════════════════════════════════════════════════════════

export function parseTrendMicro(obj: any): NormalizedLog | null {
  // Bare (TenantID, EventType) matches Microsoft / Azure / many other
  // multi-tenant JSON envelopes. Require Trend Micro-specific
  // companion (HostAgentVersion, ManagerHostName, ServerProductName,
  // ScanType, vendor tag).
  // …and `ProductName` is NOT one of those companions: it is a MANDATORY column
  // of the Microsoft Sentinel SecurityAlert table, and this parser is dispatched
  // ~2,100 lines ahead of parseMSSentinelJson — so every Sentinel alert was
  // claimed as a Trend Micro event and parseMSSentinelJson was unreachable.
  // Accept it only when it actually names Trend.
  const tmProduct = typeof obj.ProductName === "string"
    && /trend\s*micro|deep\s*security|apex\s*one|vision\s*one|tippingpoint/i.test(obj.ProductName);
  if (!obj.HostAgentVersion && !obj.ManagerHostName && !obj.ServerProductName
      && !obj.ScanType && !obj.RiskLevel && !tmProduct && !obj.AgentVersion
      && obj.vendor !== 'trendmicro' && obj.source !== 'trendmicro' && !obj.trendmicro
      && !(obj.TenantID && (obj.EventName || obj.EventID || obj.Description))) {
    return null;
  }
  // Trend Micro Vision One / Apex severity vocabulary is Critical|High|Medium|Low|
  // Informational — an EDR word-enum, not a syslog severity. normalizeLevel maps
  // Medium/Low → "info" (under-triage), so a Medium ransomware-behavior detection was
  // tagged like a routine log. Map the enum explicitly, mirroring the Defender/SentinelOne
  // EDR paths. (RiskLevel is a numeric fallback and stays on normalizeLevel.)
  const tmSevRaw = obj.Severity != null ? String(obj.Severity).toLowerCase() : "";
  const trendLevel: "error" | "warn" | "info" | "debug" =
      tmSevRaw === "critical" || tmSevRaw === "high" ? "error"
    : tmSevRaw === "medium" ? "warn"
    : tmSevRaw === "low" || tmSevRaw === "informational" || tmSevRaw === "info" ? "info"
    : normalizeLevel(obj.Severity || obj.RiskLevel || "medium");
  return {
    timestamp: obj.LogDate || obj.EventTime ? vendorTime(obj.LogDate || obj.EventTime) : new Date(),
    source: "trendmicro", level: trendLevel, category: "edr",
    // The event NAME alone is the same string for every instance of a
    // detection. Apex One puts the evidence in the process, the target it
    // acted on, and the rule that fired — "Suspicious Process Injection" said
    // nothing about winword.exe reaching into lsass.exe.
    // …and the fields above are Apex One's vocabulary. DEEP SECURITY, the other
    // product this parser serves, names the finding `MalwareName` and the scan
    // `ScanType` — neither of which was read, so an AntiMalwareEvent reduced to
    // the two words "AntiMalwareEvent": the malware family, which is the pivot
    // for "where else did this land" and the only thing distinguishing one
    // detection from another, reached no message and no column. The CEF form of
    // the same product carries it.
    message: [obj.EventName || obj.Description || obj.EventType || "",
              obj.MalwareName ? `threat=${obj.MalwareName}` : "",
              obj.ProcessName ? `process=${obj.ProcessName}` : "",
              obj.ProcessCmd ? `cmd=${String(obj.ProcessCmd).slice(0, 200)}` : "",
              obj.TargetProcess ? `target=${obj.TargetProcess}` : "",
              obj.RuleName ? `rule=${obj.RuleName}` : "",
              obj.ScanType ? `scan=${obj.ScanType}` : "",
              obj.Action ? `action=${obj.Action}` : ""].filter(Boolean).join(" ")
      || JSON.stringify(obj).substring(0, 300),
    fields: {
      ...(obj.MalwareName ? { threatName: String(obj.MalwareName).slice(0, 128) } : {}),
      ...(obj.RiskLevel ? { vendorSeverity: String(obj.RiskLevel).slice(0, 16) } : {}),
      ...(obj.ScanType ? { detectionSource: String(obj.ScanType).slice(0, 64) } : {}),
      ...(obj.RuleName ? { policyName: String(obj.RuleName).slice(0, 96) } : {}),
    },
    // Apex One names the endpoint `EndpointHostName`/`EndpointIP`; only the
    // generic spellings were read, so a critical detection arrived with no
    // host and no address — nothing to group on and nothing to act on.
    sourceIp: safeIp(obj.SourceIP || obj.HostIP || obj.EndpointIP),
    destinationIp: safeIp(obj.DestinationIP),
    // …and it states its enforcement in `Action` (Terminated / Blocked /
    // Quarantined / Passed), which was never read at all: a TERMINATED
    // injection was indistinguishable from one that was merely observed.
    action: typeof obj.Action === "string" ? obj.Action : undefined,
    user: safeUser(obj.UserName), hostname: obj.HostName || obj.EndpointHostName,
    rawLine: JSON.stringify(obj), parserUsed: "trendmicro",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 74. ESET Protect (JSON / LEEF)
// ══════════════════════════════════════════════════════════════════════════════

export function parseESET(obj: any): NormalizedLog | null {
  // Require ESET-specific fields — 'event_type' alone is too generic (Suricata, OneLogin also use it),
  // and 'threat_name' alone matched Malwarebytes / generic AV JSON. Accept threat_name only when
  // paired with another ESET marker (ipv4, occured, source_uuid, threat_type, threat_handled).
  // …and `threat_type` is not an ESET marker either — it is what every AV and
  // SASE product calls the same field. Paired with `threat_name` it made this
  // gate read as "any JSON naming a threat and its type", so a Cato Networks
  // anti-malware BLOCK was claimed here: reported as ESET, message "Security
  // Trojan.GenericKD on " with an empty host, and the user, both addresses and
  // the Block verdict all dropped. `ipv4`, `occured` (ESET's own misspelling),
  // `source_uuid` and `threat_handled` stay — those ARE ESET's.
  if (!obj.scanner_id && !obj.eset_version
      && !(obj.threat_name && (obj.ipv4 || obj.occured || obj.source_uuid || obj.threat_handled !== undefined))) return null;
  return {
    timestamp: obj.occured || obj.firstseen ? vendorTime(obj.occured || obj.firstseen) : new Date(),
    source: "eset", level: obj.threat_name ? "warn" : "info", category: "edr",
    // What the product did about it and to which file were dropped: the
    // record says "Cleaned by deleting" and names the object, and the message
    // said only that a threat existed.
    message: [`${obj.event_type || ""} ${obj.threat_name || ""} on ${obj.hostname || ""}`.trim(),
              typeof obj.object_uri === "string" && obj.object_uri ? `object=${obj.object_uri.slice(0, 300)}` : "",
              typeof obj.action_taken === "string" && obj.action_taken ? `action=${obj.action_taken}` : "",
              obj.threat_handled === false ? "NOT HANDLED" : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.ipv4 || obj.source_address), user: safeUser(obj.username || obj.account),
    hostname: obj.hostname,
    action: typeof obj.action_taken === "string" && obj.action_taken
      ? (/clean|delet|quarantin|block|terminat/i.test(obj.action_taken) && obj.threat_handled !== false ? "blocked" : obj.action_taken.toLowerCase())
      : undefined,
    fields: {
      ...(obj.threat_name ? { threatName: String(obj.threat_name).slice(0, 200) } : {}),
      ...(typeof obj.object_uri === "string" && obj.object_uri ? { filePath: obj.object_uri.replace(/^file:\/\/\//, "").slice(0, 400) } : {}),
      ...(typeof obj.action_taken === "string" && obj.action_taken ? { vendorAction: obj.action_taken.slice(0, 80) } : {}),
      ...(typeof obj.processname === "string" && obj.processname ? { processName: obj.processname.slice(0, 300) } : {}),
      ...(typeof obj.hash === "string" && /^[0-9a-f]{40}$/i.test(obj.hash) ? { sha1: obj.hash.toLowerCase() } : {}),
    },
    rawLine: JSON.stringify(obj), parserUsed: "eset",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 75. Symantec / Broadcom Endpoint Protection (syslog / JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseSymantecEP(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `sep\b` was case-INSENSITIVE, so it matched `Sep` — the month. Every
  // RFC-3164 line dated in September satisfied this parser's own guard, which
  // made it a catch-all for one month a year: called directly it claims an
  // nginx access line and an sshd logon, both purely on their `Sep  9` header.
  // Verified as NOT reaching parseLogLine: the dispatch site's pre-filter
  // (Symantec|SEPM|SymantecServer|Risk name|Virus Found) does not carry the
  // `sep` alternative, so end-to-end nothing is misrouted today and no corpus
  // record changes. This closes the trap rather than a live defect — the guard
  // and the pre-filter disagreeing is what makes it one, and the function is
  // exported and called directly by the verification tooling.
  // Uppercase `SEP` is the product abbreviation; requiring the case and
  // rejecting a following day-of-month keeps "SEP client" and drops "Sep  9".
  if (!/Symantec|SEPM|SymantecServer/i.test(line) && !/\bSEP\b(?!\s+\d{1,2}\b)/.test(line)
      && !/Risk\s+name|Security Risk Found|Virus Found/i.test(line)) return null;
  // Symantec DLP is a DIFFERENT product from Symantec Endpoint Protection, and
  // the bare word "Symantec" claimed it — so a DLP incident blocking 4,210
  // credit-card numbers on their way to a personal mailbox was filed as an EDR
  // record, category `edr`, with the raw line as its message and no verdict
  // even though the record says Blocked=Yes.
  if (/\bSymantecDLP\b/i.test(line) || (/\bIncident ID=/i.test(line) && /\bMatch Count=/i.test(line))) return null;
  return {
    timestamp: new Date(), source: "symantec-ep",
    // Symantec states the severity in the line (`Severity: High` on SEPM IPS
    // alerts, `Severity=High` on DLP incidents) and it was not read at all —
    // the level came only from a keyword test that an "IPS Alert … attack
    // blocked" line does not satisfy, so a blocked web attack and a PCI DLP
    // incident both graded `info`. The keyword test is kept as the floor.
    // Stump Industries, LLC
    level: (() => {
      const sev = line.match(/\bSeverity\s*[=:]\s*"?([A-Za-z]+)/i)?.[1];
      if (sev) {
        if (/critical|high/i.test(sev)) return "error" as const;
        if (/medium|major/i.test(sev)) return "warn" as const;
        if (/low|minor|info/i.test(sev)) return "info" as const;
      }
      return /virus|risk|threat|intrusion|tamper/i.test(line) ? "warn" as const : "info" as const;
    })(), category: /,Administrator log on (?:failed|succeeded)\b/.test(line) ? "authentication" : "edr",
    message: line, sourceIp: safeIp(extractIPs(line)[0]),
    fields: (() => {
      const f: Record<string, string> = {};
      const put = (k: string, re: RegExp) => { const v = line.match(re)?.[1]?.trim(); if (v) f[k] = v.slice(0, 400); };
      put("threatName", /\bRisk name:\s*([^,]+)/i);
      put("filePath", /\bFile path:\s*([^,]+)/i);
      put("fileHash", /\bApplication hash:\s*([0-9A-Fa-f]{32,64})\b/i);
      put("detectionSource", /,Source:\s*([^,]+)/);
      put("requestedAction", /\bRequested action:\s*([^,]+)/i);
      put("groupName", /\bGroup Name:\s*([^,]+)/i);
      return Object.keys(f).length ? f : undefined;
    })(),
    // SEPM writes its records as comma-separated `Label: value` pairs, so a
    // value ends at the comma: `User Name: mreyes,Source Computer Name: ` read
    // with \S+ gave the user "mreyes,Source". The management server's own
    // admin log names the administrator as `Admin: <name>`.
    user: safeUser(line.match(/User:\s*([^\s,;]+)/i)?.[1] || line.match(/User\s+Name:\s*([^\s,;]+)/i)?.[1]
      || line.match(/,Admin:\s*([^\s,;]+)/)?.[1]),
    // SEPM names the endpoint "Computer: XYZ" in alerts and "Computer name: XYZ"
    // in the risk log; the syslog header names the management server, which is
    // not the machine the virus was found on.
    hostname: line.match(/\bComputer(?:\s+name)?:\s*([^\s,;]+)/i)?.[1],
    // DLP incident syslog carries the enforcement verdict in
    // BlockedStatus=; EP risk logs use "Action:"; IPS alerts phrase the
    // verdict as "attack blocked" / "Traffic has been blocked".
    action: line.match(/\bBlockedStatus[=:]\s*"?(\w+)/i)?.[1]?.toLowerCase()
      ?? (/,Administrator log on failed\b/.test(line) ? "login_failed"
        : /,Administrator log on succeeded\b/.test(line) ? "login" : undefined)
      // The risk log states three actions; "Actual action" is what happened.
      ?? line.match(/\bActual action:\s*([\w ]+?)(?:[,;]|$)/i)?.[1]?.trim().toLowerCase()
      ?? line.match(/\bAction:\s*([\w ]+?)(?:[,;]|$)/i)?.[1]?.trim().toLowerCase()
      ?? (/\b(?:attack|traffic)\s+(?:has\s+been\s+)?blocked\b/i.test(line) ? "blocked" : undefined),
    rawLine: line, parserUsed: "symantec-ep",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 76. Sophos Central / Intercept X (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseSophosCentral(obj: any): NormalizedLog | null {
  // `endpoint_id` was listed here as Sophos-distinctive. It is not — it is Cortex
  // XDR's PRIMARY field, and this parser sits ~47,000 lines ahead of parseCortexXDR
  // in source order, so every Cortex telemetry record was claimed as Sophos Central:
  // wrong vendor, the endpoint_id written into hostname in place of host_name, and
  // the user, IP and process command line all dropped. `location` and `group` are
  // likewise generic. Require a marker that really is Sophos-only — endpoint_type,
  // customer_id, the Sophos `Event::…` type namespace, or an explicit vendor tag —
  // and accept endpoint_id only alongside one of those.
  const sophosType = typeof obj.type === "string" && obj.type.startsWith("Event::");
  if (!obj.endpoint_type && !obj.customer_id && !sophosType
      && obj.vendor !== 'sophos' && obj.source !== 'sophos-central' && !obj.sophos_central) {
    return null;
  }
  if (!obj.severity && !obj.endpoint_id) return null;
  // Sophos Central's Common API `severity` enum is exactly low|medium|high (no
  // "critical") — an EDR word-enum, not a syslog severity. normalizeLevel maps
  // medium/low → "info" and only high → "warn", so no Sophos alert could ever reach
  // "error" and a Medium threat detection was tagged like a routine log (under-triage).
  // Map explicitly, mirroring the Defender/SentinelOne EDR paths: high is the maximum
  // Sophos severity (a running-malware detection) → error.
  const sophosSev = String(obj.severity ?? "").toLowerCase();
  const sophosLevel: "error" | "warn" | "info" | "debug" =
      sophosSev === "high" ? "error"
    : sophosSev === "medium" ? "warn"
    : sophosSev === "low" ? "info"
    : normalizeLevel(obj.severity || "medium");
  return {
    timestamp: obj.when || obj.created_at ? vendorTime(obj.when || obj.created_at) : new Date(),
    source: "sophos-central", level: sophosLevel, category: "edr",
    // `description` is where Sophos puts what was actually detected and where —
    // "Ransomware detected in C:\\Users\\jrivera\\Documents". Dropping it left
    // the message naming the detection class and the endpoint but not the path,
    // which is the part an analyst acts on.
    message: [`${obj.type || ""}: ${obj.name || obj.threat || ""} on ${obj.location || ""}`.trim(),
              typeof obj.description === "string" ? obj.description.slice(0, 300) : ""]
             .filter(Boolean).join(" — "),
    sourceIp: safeIp(obj.source_info?.ip),
    // The line above said "customer_id is only a tenant id" and then fell back
    // to it anyway, so EVERY alert in the tenant carried the same value in the
    // user column — one fabricated principal shared by the whole estate, which
    // is worse than an empty column: an empty one cannot be counted, while this
    // one groups unrelated endpoints under a single "account".
    //
    // Sophos names the affected principal in `source`, but that field carries
    // an endpoint hostname on some event types. Only take it when it looks like
    // a principal — an address or a DOMAIN\\user — rather than guessing.
    user: safeUser(obj.user
      ?? (typeof obj.source === "string" && /@|\\/.test(obj.source) ? obj.source : undefined)),
    // On a THREAT event `location` is the malware's file path, not a host — so
    // "C:\Users\mchen\Downloads\invoice.exe" was landing in `hostname`. That is a
    // grouping entity: every threat on one endpoint grouped under a different
    // "host", so no per-endpoint threshold rule could accumulate, and the real
    // endpoint identifier was discarded because `location` won the `||`.
    hostname: (() => {
      const loc = typeof obj.location === "string" ? obj.location : "";
      const looksLikePath = /^[a-zA-Z]:[\\/]|^[\\/]{1,2}[^\\/]|[\\/].*\.[a-zA-Z0-9]{2,4}$/.test(loc);
      return (loc && !looksLikePath) ? loc
        : (obj.endpoint_hostname || obj.hostname || obj.endpoint_id || undefined);
    })(),
    // Explicit action when present (WebControlViolation), else the last
    // segment of the Event::Endpoint::Threat::CleanedUp type token.
    // The last segment of `Event::Endpoint::Threat::CleanedUp` is "CleanedUp",
    // which normalizeAction's anchored vocabulary does not recognise — so a
    // Sophos cleanup never reached the canonical quarantine bucket and the rule
    // that fires when an endpoint product stops malware could not see it.
    // …and that fix stopped one case short. `CleanedUp` maps to quarantine, but
    // `CleanupFailed` / `NotCleanedUp` fell straight through as themselves —
    // values no outcome filter recognises. So the one Sophos outcome that means
    // THE MALWARE IS STILL RUNNING was the one outside the verdict vocabulary,
    // while the harmless successful cleanup was inside it. Map the failure to a
    // recognised not-contained verdict so the two are distinguishable.
    action: (() => {
      const verb = obj.action
        ?? (typeof obj.type === "string" ? obj.type.split("::").pop() : undefined);
      if (typeof verb === "string" && /(?:Cleanup|Clean|Remediation)?Fail|NotCleaned|NotRemediated/i.test(verb)) {
        return "allow";   // detected and NOT contained
      }
      return normalizeAction(verb);
    })(),
    rawLine: JSON.stringify(obj), parserUsed: "sophos-central",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 77. CyberArk PAM (syslog)
// ══════════════════════════════════════════════════════════════════════════════

export function parseCyberArk(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The bare acronyms PSM/CPM/PVWA matched inside unrelated words — "up**sm**on"
  // hit PSM and every NUT battery event was filed as privileged access. Anchor
  // the short acronyms on word boundaries; keep the full product names loose.
  if (!/CyberArk|PrivateArk|\bVault\b|\bPVWA\b|\bPSM\b|\bCPM\b/i.test(line)) return null;
  // This parser sets `message: line` and reads nothing but a user — and it ran
  // at dispatch position 42 while parseCyberArkPAS, which reads the Safe, the
  // activity, the target account and the result, ran at 1148. So a contractor
  // retrieving a production database password arrived at `info` with the raw
  // line as its message and no target account: the single most consequential
  // record a PAM system emits, unparsed, because the thinner parser was
  // earlier in the list. Defer when the record carries the PAS vocabulary.
  // Kept in step with the matching condition in the dispatch pre-filter.
  if (/\bSafe=/i.test(line) && /\b(?:Activity|Requester)=/i.test(line)) return null;
  return {
    timestamp: new Date(), source: "cyberark",
    level: /fail|error|denied|suspicious|violation/i.test(line) ? "warn" : "info",
    category: "privileged_access",
    message: line, sourceIp: safeIp(extractIPs(line)[0]),
    user: safeUser(line.match(/(?:Issuer|User|Requester)[=:\s]+(\S+)/i)?.[1]),
    rawLine: line, parserUsed: "cyberark",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 78. OneLogin (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseOneLogin(obj: any): NormalizedLog | null {
  if (!obj.event_type_id && !obj.actor_user_name) return null;
  // event_type_id alone is not OneLogin-distinctive: Cisco Secure Endpoint
  // events carry a numeric event_type_id too (e.g. 1090519054), and this gate
  // used to claim a "Threat Detected" AMP record as an authentication event —
  // computer, file and detection all dropped. Demand one of the fields the
  // Events API actually populates alongside the id.
  if (!obj.actor_user_name && !obj.user_name && obj.actor_user_id == null && obj.user_id == null
      && obj.account_id == null && obj.ipaddr === undefined && obj.notes === undefined && !obj.app_name) return null;
  // The Events API exposes a NUMERIC event_type_id and puts the human-readable
  // description in `notes`; it does not send an `event_type` string. The message
  // was built from that missing field plus actor_user_name, so a real record
  // rendered as literally " by unknown" — no event, no principal, and `notes`
  // ("Failed authentication", "MFA denied", …) discarded. Resolve the code first
  // and fall back through the fields the API actually populates.
  // …and `event_type_name` — which the Events API populates on every record and
  // which names the event outright ("user_deactivated_otp_device") — was not in
  // the chain at all, so a record carrying it still fell through to the opaque
  // `event_24`. A numbered action matches no rule and reads as nothing.
  const oneLoginAction: string | undefined = obj.event_type || obj.event_type_name
    || ({ "5": "login_success", "6": "login_failed", "8": "logout" } as Record<string, string>)[String(obj.event_type_id)]
    || (obj.event_type_id != null ? `event_${obj.event_type_id}` : undefined);
  const oneLoginUser = obj.actor_user_name || obj.user_name;
  return {
    timestamp: obj.created_at || obj.event_timestamp ? vendorTime(obj.created_at || obj.event_timestamp) : new Date(),
    source: "onelogin",
    // Removing a user's MFA device, deactivating a factor or resetting a
    // password on someone else's account is the step an account takeover takes
    // before it uses the account — and every one of them graded `info`, because
    // the level looked only for failure words.
    level: (Number(obj.event_type_id) === 6
            || /fail|denied|locked|mfa_denied/i.test(String(obj.event_type ?? ""))
            || /fail|denied|locked|invalid|suspicious/i.test(String(obj.notes ?? ""))
            || /deactivated_otp|removed_otp|deleted_otp|mfa_.*(?:remov|deactiv|reset)|otp_device|password_reset|privilege|assumed/i
                 .test(String(oneLoginAction ?? ""))) ? "warn" : "info",
    category: "authentication",
    // The account the action was performed ON is a different principal from the
    // one who performed it, and only the actor was named. An admin removing
    // someone else's MFA device read identically to that person removing their
    // own.
    message: [oneLoginAction ?? "onelogin event", obj.notes || "",
              oneLoginUser ? `by ${oneLoginUser}` : "",
              obj.user_name && obj.user_name !== oneLoginUser ? `target=${obj.user_name}` : "",
              obj.otp_device_name ? `device="${obj.otp_device_name}"` : "",
              obj.app_name ? `app=${obj.app_name}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.ipaddr || obj.ip_address), user: safeUser(oneLoginUser),
    action: oneLoginAction,
    fields: {
      ...(obj.user_name && obj.user_name !== oneLoginUser
        ? { targetUser: String(obj.user_name).slice(0, 128) } : {}),
      ...(obj.event_type_id != null ? { eventId: Number(obj.event_type_id) } : {}),
      ...(obj.app_name ? { application: String(obj.app_name).slice(0, 128) } : {}),
    },
    rawLine: JSON.stringify(obj), parserUsed: "onelogin",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 79. Mimecast (JSON)
// ══════════════════════════════════════════════════════════════════════════════

export function parseMimecast(obj: any): NormalizedLog | null {
  // Bare senderAddress / recipientAddress / route matches generic
  // email JSON. policyName is too generic too (any rules engine has
  // it). Demand a Mimecast-distinctive marker.
  //
  // `senderIP`/`sourceIP` alone overlap with Proofpoint — Proofpoint also
  // emits senderIP. Only count those when paired with Mimecast's
  // *Address-suffixed* fields (senderAddress / recipientAddress) instead of
  // Proofpoint's bare `sender` / `recipient`.
  const mimecastAddressShape = !!(obj.senderAddress || obj.recipientAddress);
  const hasIPMarker = (obj.senderIP || obj.sourceIP) && mimecastAddressShape;
  if (!obj.aCode && !obj.acCode && !obj.heldReason
      && !hasIPMarker && !obj.mailbox
      && obj.vendor !== 'mimecast' && obj.source !== 'mimecast' && !obj.mimecast
      && !(obj.senderAddress && obj.recipientAddress && (obj.subject || obj.attachments || obj.spamScore))) {
    return null;
  }
  // `act` (lowercase) is the spelling Mimecast's SIEM feed uses; only the
  // capitalised forms were read, so on those records the verdict was absent
  // altogether.
  const _mcActRaw = String(obj.Act ?? obj.Action ?? obj.act ?? obj.action ?? "").trim();
  const _mcCode: Record<string, "block" | "allow"> = {
    hld: "block", rej: "block", bnc: "block", def: "block",
    acc: "allow", del: "allow", none: "allow",
  };
  const _mcMapped = _mcCode[_mcActRaw.toLowerCase()];
  const _mcVerdict = _mcMapped ?? (_mcActRaw || undefined);
  const _mcBlocked = _mcMapped === "block" || /^block/i.test(_mcActRaw);
  // The comment two lines below already says SIEM-feed records use the bare
  // "IP" key — and the same feed capitalises the rest: Sender, Rcpt, Subject,
  // SpamScore. Only the lowerCamel policy-log spellings were read, so a receipt
  // record rendered `verdict=block  →  subj: ""` — no sender, no recipient, an
  // empty subject asserted as the subject line, and `user` unset on an email
  // security event. The one shape this parser exists to read was the one it
  // could not populate.
  const _mcFrom = String(obj.senderAddress ?? obj.Sender ?? obj.sender ?? obj.headerFrom ?? "");
  const _mcTo = String(obj.recipientAddress ?? obj.Rcpt ?? obj.recipient ?? "");
  const _mcSubj = String(obj.subject ?? obj.Subject ?? "");
  const _mcSpamScore = obj.SpamScore ?? obj.spamScore ?? obj.spam_score;
  // THE AUTHENTICATION RESULTS, which decide whether the mail was FORGED, were
  // dropped whole. A Mimecast receipt record carrying `"spf":"fail","dkim":"none",
  // "dmarc":"reject"` on a message from the owner's address to the accounts-payable
  // clerk composed to `verdict=hold ceo@corp.example → ap@corp.example subj: "RE:
  // payment"` — the one sentence a responder needs ("this did not come from us")
  // nowhere in it. For an email-security product's own log that is the equivalent of
  // dropping the verdict: the spam score and the hold reason survived, and the three
  // fields that say the sender is not who they claim did not.
  //
  // Both spellings, because the SIEM feed capitalises what the policy log does not —
  // the same split this parser already handles for Sender, Rcpt and SpamScore.
  const _mcAuth = [["spf", obj.Spf ?? obj.spf], ["dkim", obj.Dkim ?? obj.dkim],
                   ["dmarc", obj.Dmarc ?? obj.dmarc]]
    .filter(([, v]) => typeof v === "string" && v)
    .map(([k, v]) => `${k}=${String(v).slice(0, 24)}`).join(" ");
  return {
    timestamp: obj.datetime || obj.received ? vendorTime(obj.datetime || obj.received) : new Date(),
    // `route` is inbound/outbound — a DIRECTION, not a verdict — and it was tested
    // FIRST, so `status` was only consulted when route was absent. With route
    // present (always, on real records) a policy-HELD or REJECTED message was
    // byte-identical to a delivered one: same level, no action, and the status
    // absent from the message entirely.
    // Mimecast states the verdict as a THREE-LETTER CODE, and only `status`
    // drove the level — so a message HELD by Impersonation Protect (act=hld)
    // was byte-identical to a delivered one: level info, and a verdict of the
    // literal string "hld", which matches no rule in the library. The codes are
    // Mimecast's own documented vocabulary: acc/del accepted or delivered,
    // hld held, rej rejected, bnc bounced, def deferred.
    source: "mimecast",
    level: _mcBlocked ? "warn"
      : /reject|held|bounce|block|quarantin/i.test(String(obj.status ?? "")) ? "warn"
      : /reject|held|bounce|block/i.test(String(obj.route ?? "")) ? "warn" : "info",
    category: "email",
    message: [obj.route || "", obj.status ? `status=${obj.status}` : "",
              // The verdict itself was missing from the message whenever it came
              // from `act` rather than `status` — so the line read as an
              // ordinary delivery even to someone looking straight at it.
              !obj.status && _mcVerdict ? `verdict=${_mcVerdict}` : "",
              _mcFrom || _mcTo ? `${_mcFrom} → ${_mcTo}` : "",
              _mcAuth,
              _mcSubj ? `subj: "${_mcSubj}"` : "",
              obj.attachmentName || obj.attachments ? `attachment=${obj.attachmentName || obj.attachments}` : "",
              _mcSpamScore ? `spamScore=${_mcSpamScore}` : "",
              // URL Protect records: the link that was clicked or rewritten,
              // and why it was judged — the two things the record is about.
              typeof obj.url === "string" && obj.url ? `url=${obj.url.slice(0, 300)}` : "",
              typeof obj.reason === "string" && obj.reason ? `reason=${obj.reason.slice(0, 80)}` : "",
              obj.policy ? `policy=${obj.policy}` : ""].filter(Boolean).join(" "),
    // SIEM-feed records use the bare "IP" key for the connecting host and
    // carry the verdict in Act (receipt logs) or Action (policy logs).
    sourceIp: safeIp(obj.senderIP || obj.sourceIP || obj.sourceIp || obj.IP), user: safeUser(_mcFrom || undefined),
    fields: {
      ...(typeof obj.url === "string" && obj.url ? { url: obj.url.slice(0, 400) } : {}),
      ...(typeof obj.urlCategory === "string" && obj.urlCategory ? { urlCategory: obj.urlCategory.slice(0, 80) } : {}),
      ...(typeof obj.reason === "string" && obj.reason ? { reason: obj.reason.slice(0, 120) } : {}),
      ...(_mcSubj ? { emailSubject: _mcSubj.slice(0, 300) } : {}),
      ...(_mcTo ? { targetUser: String(_mcTo).slice(0, 64) } : {}),
      ...(_mcSpamScore ? { riskScore: String(_mcSpamScore) } : {}),
    },
    action: _mcVerdict
      || (/reject|held|bounce|block|quarantin/i.test(String(obj.status ?? "")) ? "block"
          : obj.status ? "allow" : undefined),
    rawLine: JSON.stringify(obj), parserUsed: "mimecast",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// 80. Barracuda Email Security (syslog / JSON)
// ══════════════════════════════════════════════════════════════════════════════

/**
 * Mimecast's SIEM log files (the "Enhanced Logging" download) are not JSON:
 * each record is one line of `key=value` pairs separated by "|", beginning
 * `datetime=…|aCode=…|acc=…`. The generic key=value reader split on spaces, so
 * a URL Protect block came out with the action "Block|" and no sender,
 * recipient or address. The keys are the ones the JSON form uses, so the line
 * is turned into that object and read by the same parser.
 */
export function readMimecastPipeRecord(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.startsWith("datetime=") || !/\|a(?:c)?Code=/.test(line)) return null;
  const obj: Record<string, string> = {};
  for (const part of line.split("|")) {
    const i = part.indexOf("=");
    if (i <= 0) continue;
    const k = part.slice(0, i).trim();
    if (!/^[A-Za-z][\w]{0,40}$/.test(k) || k in obj) continue;
    obj[k] = part.slice(i + 1).trim();
  }
  // "+0100" → "+01:00": the offset as Mimecast writes it is not ISO 8601.
  if (obj.datetime) obj.datetime = obj.datetime.replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  if (obj.Subject) obj.Subject = obj.Subject.replace(/^\\/, "");
  const parsed = parseMimecast(obj);
  return parsed ? { ...parsed, rawLine: line } : null;
}

export function parseBarracuda(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `RECV|SCAN|SEND|QUEUE` are generic mail-pipeline words — Postfix, Sendmail,
  // Exim, Exchange and every other MTA emit them, and every mail log contains an
  // `@`. So this guard claimed 15 other mail vendors' records when called
  // directly, including Proofpoint TAP and Sophos Email. The dispatch pre-filter
  // in logParsers.ts already requires Barracuda's own token; the parser must
  // require it too, or it is safe only for as long as nothing else calls it.
  if (!/barracuda|bsf/i.test(line) || !line.includes("@")) return null;
  return {
    timestamp: new Date(), source: "barracuda",
    level: /block|quarantine|virus|spam|reject/i.test(line) ? "warn" : "info", category: "email",
    message: line, sourceIp: safeIp(extractIPs(line)[0]),
    // ESS lines carry an explicit action= kv; older forms encode the verdict
    // in the process tag ("inbound/pass[9921]").
    action: line.match(/\baction=(\w+)/i)?.[1]
      ?? line.match(/\b(?:inbound|outbound)\/(\w+)/i)?.[1],
    rawLine: line, parserUsed: "barracuda",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Check Point SmartLog / OPSEC LEA
//    Key-value syslog: product= action= src= dst= orig=
// ══════════════════════════════════════════════════════════════════════════════
export function parseCheckPoint(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // Log Exporter's DEFAULT target format ("syslog") is neither of the forms
  // below: RFC 5424 with the fields in a bracketed list, `key:"value"; `
  //   <134>1 2026-07-02T11:00:00Z gw CheckPoint 18225 - [action:"Drop"; … src:"203.0.113.7"; ]
  // No `product=`, no `src=`, so the guard refused it and the generic RFC 5424
  // reader took the line: category `syslog`, no port, no rule, no user — a
  // firewall drop indistinguishable from a cron message.
  // (Recognised by its field syntax, not by the header: the RFC 5424 reader
  // strips the header before handing the body back to this chain.)
  const cpExport = /\b(?:loguid|origin|ifdir|originsicname):"[^"]*";/.test(line) && /\b(?:src|dst|action|product):"/.test(line);
  if (!cpExport && (!/product=|cp_mgmt|FW-\d+/i.test(line) || !/src=|dst=|orig=/i.test(line))) return null;
  const kv: Record<string, string> = {};
  // The bare-value class excludes `|`. Check Point's Log Exporter — the shape
  // every current deployment ships — separates fields with a PIPE and no
  // spaces, so `\S+` swallowed the entire remainder of the line as one value:
  // `action` came back as
  //   Drop|origin=10.1.1.1|src=203.0.113.66|dst=10.4.2.20|proto=6|…
  // a hundred-character string no verdict vocabulary matches, while `src`,
  // `dst`, `rule_name` and everything after them were never keys at all. A
  // firewall drop of inbound RDP arrived with no source, no destination and no
  // rule. Space-separated OPSEC/SmartLog lines are unaffected: their values
  // contain no pipes.
  // Log Exporter's delimiter is the pipe, and its values legitimately contain
  // SPACES — the firewall blade's own product name is "VPN-1 & FireWall-1". So
  // when the line uses pipes, split on them and keep each value whole; the
  // whitespace-delimited OPSEC/SmartLog form keeps its original scan.
  if (cpExport) {
    const re = /(\w+):"([^"]*)";/g;
    let m;
    while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
    // This format has no `hostname` field; the gateway names itself in the
    // RFC 5424 header, and `origin` is only its address.
    const hdr = line.match(/^(?:<\d+>)?\d\s+\S+\s+(\S+)\s+CheckPoint\s/) ?? line.match(/originsicname:"CN=([^,"]+)/);
    if (hdr && !kv.hostname) kv.hostname = hdr[1];
    if (!kv.orig && kv.origin) kv.orig = kv.origin;
    // The destination port is `service`; the source port is `s_port`.
  } else if (/\|\s*\w+=/.test(line)) {
    for (const part of line.split("|")) {
      const eq = part.indexOf("=");
      if (eq <= 0) continue;
      const rawKey = part.slice(0, eq);
      // The first segment still carries the syslog header, so take the trailing
      // word run as the key ("… cp-mgmt CheckPoint: time" → "time").
      const at = rawKey.search(/\w+$/);
      const k = at < 0 ? "" : rawKey.slice(at);
      if (!/^\w+$/.test(k)) continue;
      kv[k] = part.slice(eq + 1).trim().replace(/^"(.*)"$/, "$1");
    }
  } else {
    const re = /(\w+)="([^"]*?)"|(\w+)=([^\s|]+)/g;
    let m;
    while ((m = re.exec(line)) !== null) kv[m[1] || m[3]] = m[2] !== undefined ? m[2] : m[4];
  }
  const action = kv.action || kv.alert || "";
  // Check Point's classic name for the FIREWALL blade is "VPN-1 & FireWall-1",
  // so a substring test for "vpn" filed every ordinary firewall drop under the
  // VPN category — a mislabel that only became reachable once `product` started
  // parsing at all. The combined name is the firewall; a genuine VPN product
  // string ("Mobile Access", "IPSec VPN") has no FireWall in it.
  const cpProduct = kv.product || "";
  const cpIsFirewallBlade = /fire\s*wall/i.test(cpProduct);
  // Level is the WORST of two independent signals: (1) Check Point's explicit
  // Threat-Prevention `severity`/`loglevel` field and (2) the action keyword.
  // Deriving level from the action keyword ALONE silently under-alerted every
  // IPS/Anti-Bot/Anti-Virus detection running in Detect mode — a Critical
  // "SMB Remote Code Execution (MS17-010)" hit logs action=Detect (not
  // drop/reject/block), so the old code leveled it `info`, sinking it below
  // the `warn` floor that threat detection/alerting gates key on. Read the
  // severity field so a Critical/High detection is error/warn regardless of
  // whether the blade was in Detect or Prevent mode.
  const denyLevel: "error" | "warn" | "info" | "debug" =
    /drop|reject|block|deny|malicious/i.test(action) ? "warn" : "info";
  const cpSevLevel = checkPointSeverityLevel(kv.severity ?? kv.loglevel);
  const level = cpSevLevel ? worstLevel(cpSevLevel, denyLevel) : denyLevel;
  // The management server's audit log is not traffic: it names an
  // `administrator`, the `operation` they performed and the object it touched.
  // Read as a firewall record it came out as the one word "Accept" with no
  // account — a new administrator created in SmartConsole looked like a packet.
  const cpAudit = !!(kv.administrator && kv.operation);
  const cpLogin = cpAudit && /^log ?(?:in|out)$/i.test(kv.operation);
  const cpLoginFailed = cpLogin && /^log ?in$/i.test(kv.operation) && /reject|drop|block|deny|fail/i.test(action);
  if (cpAudit) {
    return {
      timestamp: kv.time ? vendorTime(parseInt(kv.time) * 1000) : new Date(),
      source: "checkpoint", level: cpLoginFailed ? "warn" : level,
      category: cpLogin ? "authentication" : "audit",
      message: [`Check Point audit: ${kv.operation}`, kv.objecttype ? kv.objecttype : "", kv.objectname ? `"${kv.objectname.slice(0, 128)}"` : "",
                `by ${kv.administrator}`, kv.reason ? `— ${kv.reason.slice(0, 200)}` : ""].filter(Boolean).join(" "),
      sourceIp: safeIp(kv.client_ip || kv.src), user: safeUser(kv.administrator), hostname: kv.hostname || kv.orig,
      action: cpLoginFailed ? "login_failed" : cpLogin ? (/out/i.test(kv.operation) ? "logout" : "login") : /create|add/i.test(kv.operation) ? "create" : /delete|remove/i.test(kv.operation) ? "delete" : /modif|edit|set|publish|install/i.test(kv.operation) ? "config_change" : action,
      fields: { operation: kv.operation.slice(0, 64), ...(kv.objecttype ? { objectType: kv.objecttype.slice(0, 64) } : {}), ...(kv.objectname ? { objectName: kv.objectname.slice(0, 128) } : {}),
                ...(cpLogin ? { outcome: cpLoginFailed ? "failure" : "success" } : {}) },
      rawLine: line, parserUsed: "checkpoint",
    };
  }
  return {
    timestamp: kv.time ? vendorTime(parseInt(kv.time) * 1000) : new Date(),
    source: cpIsFirewallBlade ? "checkpoint" : (cpProduct || kv.orig || "checkpoint"),
    level,
    category: /vpn/i.test(cpProduct) && !cpIsFirewallBlade ? "vpn" : "firewall",
    // The message was the raw line whenever `message`/`rule_name`/`reason` were
    // missing — and under the old split they always were. Name the decision:
    // what was done, between whom, on which service, under which rule.
    message: kv.message || kv.reason
      || [action || "event",
          kv.src && kv.dst ? `${kv.src} → ${kv.dst}${kv.service ? ":" + kv.service : ""}` : "",
          kv.rule_name ? `rule=${kv.rule_name}` : "",
          kv.layer_name ? `layer=${kv.layer_name}` : "",
          kv.protection_name ? `protection=${kv.protection_name}` : "",
          kv.ifdir && kv.ifname ? `${kv.ifdir}/${kv.ifname}` : ""].filter(Boolean).join(" ")
      || line.substring(0, 300),
    sourceIp: safeIp(kv.src),
    destinationIp: safeIp(kv.dst),
    port: safePort(kv.dport ? parseInt(kv.dport) : kv.service ? parseInt(kv.service) : undefined),
    protocol: safeProto(kv.proto),
    action,
    user: safeUser(kv.user || kv.src_user_name),
    // `origin` is the gateway's ADDRESS; Log Exporter also states its NAME in
    // `hostname`, and a name is what an analyst searches the host column for.
    hostname: kv.hostname || kv.orig,
    fields: {
      ...(kv.rule_name ? { ruleName: kv.rule_name.slice(0, 128) } : {}),
      ...(kv.layer_name ? { policyName: kv.layer_name.slice(0, 128) } : {}),
      ...(kv.ifdir ? { direction: kv.ifdir.slice(0, 16) } : {}),
      ...(kv.protection_name ? { threatName: kv.protection_name.slice(0, 200) } : {}),
    },
    rawLine: line,
    parserUsed: "checkpoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Fail2ban intrusion prevention
//    <ts> <host> fail2ban.actions[pid]: NOTICE  [jail] Ban/Unban <ip>
// ══════════════════════════════════════════════════════════════════════════════
export function parseFail2ban(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // The daemon's own log pads the logger name and space-separates the pid
  // bracket — "fail2ban.actions        [812]: NOTICE  [sshd] Ban 1.2.3.4".
  // The old pattern only matched a bracket glued to the name
  // (fail2ban.actions[812]:), a shape fail2ban does not emit, so every real
  // Ban line fell through to `raw`.
  const m = line.match(/fail2ban\.\w+\s*\[?\d*\]?:\s+\w+\s+\[(\S+)\]\s+(Ban|Unban|Found|Restore\s+Ban)\s+(\S+)/i);
  if (!m) return null;
  // fail2ban always stamps the line ("2026-08-08 14:22:31,481", local time,
  // comma millis) — honor it instead of the moment of ingest.
  const ts = line.match(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})(?:,(\d{3}))?/);
  return {
    timestamp: ts ? vendorTime(`${ts[1]}T${ts[2]}${ts[3] ? `.${ts[3]}` : ""}`) : new Date(),
    source: `fail2ban/${m[1]}`,
    level: /^ban/i.test(m[2]) ? "warn" : "info",
    category: "intrusion_prevention",
    message: `${m[2]} ${m[3]} in jail ${m[1]}`,
    sourceIp: safeIp(m[3]),
    action: m[2].toLowerCase(),
    rawLine: line,
    parserUsed: "fail2ban",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Postfix Mail Server
//    <ts> <host> postfix/<daemon>[pid]: <queueid>: message
// ══════════════════════════════════════════════════════════════════════════════
export function parsePostfix(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/postfix\/(smtpd|smtp|cleanup|qmgr|bounce|local|pipe|virtual|lmtp)\[\d+\]:\s+(.+)/i);
  if (!m) return null;
  const daemon = m[1], msg = m[2];
  const isReject = /reject:|NOQUEUE:\s+reject|status=bounced/i.test(msg);
  const ips = extractIPs(msg);

  // `user` USED TO BE "THE FIRST EMAIL ADDRESS IN THE LINE", and on a postfix
  // delivery record the first address is the RECIPIENT. So `user` meant the sender
  // on a qmgr line and the person being written TO on an smtp line — the same field,
  // two opposite meanings, decided by which daemon happened to log.
  //
  // Measured, and this is what it cost: `High-Volume Email Sending` counts a hundred
  // messages per `user`, so on postfix it was counting PER RECIPIENT. A compromised
  // mailbox sending five hundred messages to five hundred different people produced
  // five hundred buckets of one and could never fire; a newsletter sent repeatedly to
  // one address would have fired against THAT ADDRESS, naming the person receiving
  // the mail rather than the account sending it.
  //
  // `user` is the ACTOR, the way it is everywhere else in this product: the
  // authenticated submitter if the line has one, otherwise the envelope sender. A
  // delivery line names neither, so it sets no user at all rather than a wrong one —
  // and the recipient is kept in `fields.destination_user`, which is where a
  // destination belongs.
  const saslUser = msg.match(/\bsasl_username=([^\s,;]+)/i)?.[1];
  const envelopeFrom = msg.match(/\bfrom=<([^>]*)>/i)?.[1];
  const recipient = msg.match(/\b(?:to|orig_to)=<([^>]*)>/i)?.[1];
  const actor = saslUser || (envelopeFrom && envelopeFrom.includes("@") ? envelopeFrom : undefined);
  return {
    timestamp: vendorTime(extractTimestamp(line)),
    source: `postfix/${daemon}`,
    // `SASL LOGIN authentication failed` is a failed login to the mail
    // server — the line a password spray against SMTP AUTH produces — and it
    // was filed as routine mail processing at info.
    level: isReject || /\bSASL \w+ authentication failed\b/.test(msg) ? "warn" : "info",
    category: /\bSASL \w+ authentication failed\b/.test(msg) ? "authentication" : "email",
    message: msg.substring(0, 400),
    sourceIp: safeIp(ips[0]),
    action: /\bSASL \w+ authentication failed\b/.test(msg) ? "login_failed"
      : isReject ? "reject" : /status=sent/i.test(msg) ? "deliver" : "process",
    user: safeUser(actor),
    fields: recipient && recipient.includes("@") ? { destination_user: recipient } : undefined,
    rawLine: line,
    parserUsed: "postfix",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Sendmail MTA
//    <ts> <host> sendmail[pid]: <queueid>: ruleset=check_rcpt, arg1=<rcpt>,
//    relay=[ip], reject=550 5.7.1 ... / from=<...>, size=..., relay=host [ip]
// ══════════════════════════════════════════════════════════════════════════════
export function parseSendmail(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/\b(?:sendmail|sm-mta)\[\d+\]:\s+(.+)/i);
  if (!m) return null;
  const msg = m[1];
  const relayIp = msg.match(/\brelay=(?:\S+\s+)?\[([\d.]+)\]/i)?.[1];
  const rejectM = msg.match(/\breject=(\d{3})/i);
  const isReject = !!rejectM || /\b(?:rejected|Relaying denied|reject)\b/i.test(msg);
  const emailM = msg.match(/\b(?:from|to|arg1)=<([^>]+)>/i);
  return {
    timestamp: vendorTime(extractTimestamp(line)),
    source: "sendmail",
    level: isReject ? "warn" : "info",
    category: "email",
    message: msg.substring(0, 400),
    sourceIp: safeIp(relayIp ?? extractIPs(msg)[0]),
    action: isReject ? "reject" : /\bstat=Sent\b/i.test(msg) ? "deliver" : "process",
    user: safeUser(emailM?.[1]),
    rawLine: line,
    parserUsed: "sendmail",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Pulse Secure / Ivanti Connect Secure VPN
//    Syslog: primaryUsername= realm= roles= remoteAddr=
// ══════════════════════════════════════════════════════════════════════════════
export function parsePulseSecure(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // `AUT\d{8}` asked for EIGHT digits and Ivanti Connect Secure writes FIVE —
  // AUT24326, AUT23458, ADM22668. No real ICS message id has ever matched it,
  // so that alternative was dead: a line carrying nothing but its message id
  // (which is the ordinary native shape) reached no VPN parser at all and fell
  // to generic syslog, where a primary-authentication failure has no user, no
  // verdict and no level. The prefixes below are ICS's own.
  if (!/PulseSecure|ivanti|pulse_secure|Pulse\s+Secure|primaryUsername=|\b(?:AUT|ADM|SYS|NWC|WEB|ERR)\d{5,8}\b/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)="([^"]*)"|(\w+)=(\S+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1] || m[3]] = m[2] !== undefined ? m[2] : m[4];
  // The unquoted key=value branch above stops at the first space, so
  // `msg=Login failed using auth server LDAP (LDAP). Reason: Failed` captured
  // exactly "Login" — and BOTH the level and the verdict are derived from that
  // string. A failed VPN authentication therefore came out `action: allow` at
  // `info`: the single worst thing this parser can say, because a
  // credential-stuffing run against the VPN then looks like a series of
  // successful logins. `msg=` is the trailing field in the Pulse/Ivanti syslog
  // line, so slice it to end-of-line rather than to the first space.
  const msgTail = /\bmsg=(.*)$/i.exec(line)?.[1]?.trim();
  const msg = msgTail || kv.message || kv.msg || line;
  // …and read the verdict from the whole line as a backstop, so a future
  // truncation cannot silently invert it again.
  const failed = /\b(fail(ed|ure)?|denied|invalid|reject(ed)?|unauthori[sz]ed)\b/i.test(msg)
    || /\b(login failed|authentication fail|access denied|logon failure)\b/i.test(line);
  return {
    // Hardcoded `new Date()` stamped INGEST time on a VPN record. parseLogLine's
    // clamp salvage hides that end-to-end whenever the line carries a leading
    // timestamp, which is why it survived — but a forwarded or replayed batch
    // then lands outside every time-windowed rule that should have matched it.
    timestamp: extractTimestamp(line) ?? new Date(),
    source: "pulse-secure-vpn",
    level: failed ? "warn" : "info",
    category: "vpn",
    message: msg.substring(0, 400),
    sourceIp: safeIp(kv.remoteAddr || extractIPs(line)[0]),
    // A sign-in is a sign-in: "Login failed" counted as a firewall-style deny,
    // so the VPN's own failed logins fed no brute-force rule.
    action: /\bLogin failed\b/i.test(msg) ? "login_failed" : /\bLogin succeeded\b/i.test(msg) ? "login" : failed ? "deny" : "allow",
    // The native Pulse/Ivanti syslog format is POSITIONAL, not key=value:
    //   … - ive - [203.0.113.9] jdoe(Users)[Employees] - Login failed …
    // Reading only kv.primaryUsername meant every native-format line — including
    // every authentication FAILURE — arrived with no username at all, so a
    // credential-stuffing run against the VPN could not be attributed or counted.
    user: safeUser(kv.primaryUsername || kv.user
      // …and the positional form carries an optional REALM prefix,
      // `Root::jrivera(Users)[]`, whose `::` is not in the name class — so the
      // realm-qualified shape, which is what an ICS with more than one auth
      // realm emits, matched nothing and left the account empty again. Take the
      // part after the realm separator.
      || line.match(/\]\s+(?:[A-Za-z0-9._-]{1,64}::)?([A-Za-z0-9._\\@-]+)\s*\([^)]*\)\s*\[/)?.[1]
      || line.match(/\bfor user\s+([A-Za-z0-9._\\@-]+)/i)?.[1]),
    rawLine: line,
    parserUsed: "pulse-secure",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco Firepower Threat Defense (FTD) — extends ASA syslog with intrusion/malware events
//    %FTD-2-430001: Intrusion Event: SourceIP=... DestinationIP=... Message=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoFTD(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const m = line.match(/%FTD-(\d)-(\d+):\s*(.*)/i);
  if (!m) return null;
  const msg = m[3];
  // FTD emits BOTH pair styles: "SourceIP=1.2.3.4" on intrusion/malware events
  // and the structured "SrcIP: 1.2.3.4, DstPort: 445" on connection events
  // (430002/430003 as exported by FMC). Reading only "=" made this parser
  // weaker than the generic cisco parser on the vendor's most common shape.
  const kv: Record<string, string> = {};
  const re = /(\w+)[=:]\s*([^,\s]+)/g;
  let kvm;
  while ((kvm = re.exec(msg)) !== null) kv[kvm[1]] = kvm[2];
  const msgId = parseInt(m[2]);
  // Malware IDs (430004–430006) are a subset of the old intrusion range
  // (430001–430006) which was tested first, so "malware" was dead and FTD
  // malware events were labeled "ids". Narrow intrusion to the non-malware IDs.
  const isMalware  = msgId >= 430004 && msgId <= 430006;
  const isIntrusion = msgId >= 430001 && msgId <= 430003;
  // Connection events stamp the flow's own FirstPacketSecond/EventSecond —
  // honor them rather than the moment of ingest.
  const evtSec = kv.FirstPacketSecond ?? kv.EventSecond ?? kv.LastPacketSecond;
  const evtTs = evtSec ? new Date(evtSec) : null;
  return {
    timestamp: evtTs && !isNaN(evtTs.getTime()) ? evtTs : new Date(),
    source: "cisco-ftd",
    level: parseInt(m[1]) <= 3 ? "error" : parseInt(m[1]) <= 5 ? "warn" : "info",
    category: isIntrusion ? "ids" : isMalware ? "malware" : /deny|drop/i.test(msg) ? "firewall" : "network",
    message: msg,
    sourceIp: safeIp(kv.SourceIP || kv.SrcIP || kv.src || extractIPs(msg)[0]),
    destinationIp: safeIp(kv.DestinationIP || kv.DstIP || kv.dst || extractIPs(msg)[1]),
    // Destination port only — SrcPort is the ephemeral client port, and the
    // service port is what every detection rule pivots on.
    port: safePort(kv.DestinationPort ?? kv.DstPort ? parseInt(kv.DestinationPort ?? kv.DstPort) : undefined),
    protocol: safeProto(kv.Protocol),
    action: /deny|drop|block/i.test(msg) ? "blocked" : /allow|permit/i.test(msg) ? "allowed" : undefined,
    // Read from the `User:` FIELD. The key scan above also meets the word
    // "User" inside the classification text ("Attempted User Privilege Gain")
    // and returned "Privilege" as the account on every such intrusion event.
    // FTD writes "Unknown" / "No Authentication Required" when it has no identity.
    user: (() => {
      const u = msg.match(/(?:^|,\s*)User:\s*([^,]+)/)?.[1]?.trim();
      return u && !/^(unknown|no authentication required|not found)$/i.test(u) ? safeUser(u) : undefined;
    })(),
    rawLine: line,
    parserUsed: "cisco-ftd",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Cisco ISE (Identity Services Engine) — RADIUS/802.1x/EAP auth events
//    <ts> hostname CISE_Passed_Authentications  SEVERITY MSGID Message=... User=... Protocol=...
// ══════════════════════════════════════════════════════════════════════════════
export function parseCiscoISE(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/CISE_|Cisco ISE|cise-/i.test(line)) return null;
  const kv: Record<string, string> = {};
  const re = /(\w+)=([^,;\s]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  const isFailure = /fail|reject|deny|error/i.test(line);
  // The administrator audit names the admin as AdminName and the client as
  // AdminIPAddress; neither was read, so a failed console login had no account.
  const user = kv.User || kv.UserName || kv.username || kv.AdminName;
  const iseAuthFail = /\bFailed-Attempt\b|authentication failed/i.test(line);
  return {
    timestamp: new Date(),
    source: "cisco-ise",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: line.replace(/^.*CISE_\w+\s+/i, "").substring(0, 400),
    sourceIp: safeIp(kv.AdminIPAddress || kv.NAS_IP || kv.NASIPAddress || kv.Remote_Address || extractIPs(line)[0]),
    protocol: safeProto(kv.Protocol || kv.NetworkDeviceGroups),
    action: iseAuthFail ? "login_failed" : isFailure ? "deny" : "allow",
    user: safeUser(user),
    rawLine: line,
    parserUsed: "cisco-ise",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Barracuda NG Firewall (NOT email — separate product)
//    Type=TRAFFIC Src-IP= Src-Port= Dst-IP= Dst-Port= Action= Service= Application=
// ══════════════════════════════════════════════════════════════════════════════
export function parseBarracudaNGFW(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  const isCloudGen = /box_Firewall_Activity/i.test(line);
  if (!isCloudGen && (!/Type=(TRAFFIC|ALERT|AUDIT|VPN|IPS|URL)/i.test(line) || !/Src-IP=|SrcIP=/i.test(line))) return null;
  const kv: Record<string, string> = {};
  const re = /([A-Za-z_-]+)=([^,\s]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1].replace(/-/g, "")] = m[2];
  // CloudGen 'box_Firewall_Activity' form uses camelCase keys (srcIP=,
  // dstPort=, proto=) and carries the verdict in info=Allowed|Blocked or
  // the 'FW ALLO:'/'FW BLOC:' tag rather than Action=.
  const cloudGenAction = isCloudGen
    ? (kv.info || (/\bFW\s+BLOC\b/i.test(line) ? "blocked" : /\bFW\s+ALLO\b/i.test(line) ? "allowed" : ""))
    : "";
  const action = kv.Action || kv.action || cloudGenAction || "";
  const srcIp = kv.SrcIP || kv.srcIP;
  const dstIp = kv.DstIP || kv.dstIP;
  const dstPort = kv.DstPort || kv.dstPort;
  return {
    timestamp: kv.Date || kv.Time ? vendorTime(`${kv.Date} ${kv.Time}`) : new Date(),
    source: "barracuda-ngfw",
    level: /block|deny|drop|alert/i.test(action) ? "warn" : "info",
    category: /IPS|intrusion/i.test(kv.Type || "") ? "ids" : "firewall",
    // The destination PORT, the protocol and the rule that made the decision
    // were parsed into `kv`, filed into typed columns, and left out of the
    // message — and 1412 of the 1440 shipped rule conditions match on `message`.
    // A firewall block reading "FWD Blocked  src=193.169.255.34 dst=10.70.1.15"
    // does not say what was blocked or by which rule: 1433 (SQL Server) from a
    // hostile source was indistinguishable in the searchable text from any other
    // deny. The empty gap between "Blocked" and "src=" is the absent service.
    message: [kv.Type || kv.type || "TRAFFIC",
              action,
              kv.Application || kv.Service || kv.dstService || "",
              srcIp ? `src=${srcIp}` : "",
              dstIp ? `dst=${dstIp}` : "",
              dstPort ? `dport=${dstPort}` : "",
              kv.Protocol || kv.proto ? `proto=${kv.Protocol || kv.proto}` : "",
              kv.rule || kv.Rule ? `rule=${kv.rule || kv.Rule}` : "",
             ].filter(Boolean).join(" ").slice(0, 500),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    protocol: safeProto(kv.Protocol || kv.proto || kv.Service),
    action: action.toLowerCase(),
    user: safeUser(kv.User),
    rawLine: line,
    parserUsed: "barracuda-ngfw",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Huawei USG Firewall
//    %%01VSYS/SEVERITY/MSG_ID(tag): Src:IP/Port -> Dst:IP/Port Protocol=TCP action=deny
// ══════════════════════════════════════════════════════════════════════════════
export function parseHuaweiUSG(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/%%\d+\w+\/\d+\/|Huawei|HUSRG|USG\d/i.test(line)) return null;
  const ips = extractIPs(line);
  const action = /deny|block|drop/i.test(line) ? "blocked" : /permit|allow|pass/i.test(line) ? "allowed" : undefined;
  // Session/attack logs use structured kv: Protocol=tcp, SourcePort=52344,
  // DestinationPort=443; older forms use "-> ip:port".
  const proto = line.match(/\bProtocol=(\w+)/i)?.[1]?.toLowerCase();
  const portM = line.match(/\bDestinationPort=(\d+)/i) ?? line.match(/(?:->|Dst:)\S+?:(\d+)/i);
  return {
    timestamp: new Date(),
    source: "huawei-usg",
    level: /deny|block|attack|intrusion|threat/i.test(line) ? "warn" : "info",
    category: "firewall",
    message: line.replace(/^.*%%\d+\w+\/\d+\/\w+[():\s]+/i, "").substring(0, 300),
    sourceIp: safeIp(ips[0]),
    destinationIp: safeIp(ips[1]),
    port: safePort(portM ? parseInt(portM[1]) : undefined),
    protocol: safeProto(proto),
    action,
    rawLine: line,
    parserUsed: "huawei-usg",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Forcepoint NGFW (Stonesoft)
//    action=DROP protocol=TCP src_ip= src_port= dst_ip= dst_port= policy=
// ══════════════════════════════════════════════════════════════════════════════
export function parseForcepoint(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // A vendor token is REQUIRED. The old gate also claimed on bare
  // `action=(DROP|ALLOW|DISCARD|REFUSE)` — but `action=ALLOW src_ip=… dst_ip=…`
  // is a generic firewall kv shape shared by many vendors, so this parser
  // shadowed every later kv firewall parser whose lines carried those fields
  // (documented collision from the Round-279 corpus work). NodeId=/situation=
  // cover Stonesoft/SMC exports that omit the vendor name itself.
  if (!/forcepoint|stonesoft|\bSMC\b|NodeId=|situation=/i.test(line)) return null;
  if (!/src_ip=|dst_ip=/i.test(line)) return null;
  const kv: Record<string, string> = {};
  // The value class forbade whitespace, so a quoted value — which is how this
  // vendor writes one that contains a space, `policy="Internet Access Full"` —
  // came back as `"Internet` with the opening quote attached. Honour the quote
  // first; a bare value still ends at whitespace, so nothing that parsed
  // before parses differently.
  const re = /(\w+)=(?:"([^"]*)"|'([^']*)'|([^\s]+))/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2] ?? m[3] ?? m[4];
  return {
    timestamp: kv.date || kv.time ? vendorTime(`${kv.date} ${kv.time}`) : new Date(),
    source: "forcepoint-ngfw",
    level: /DROP|DISCARD|REFUSE/i.test(kv.action || "") ? "warn" : "info",
    category: /ips|intrusion/i.test(kv.type || "") ? "ids" : "firewall",
    message: `${kv.action} ${kv.protocol} ${kv.src_ip}:${kv.src_port} -> ${kv.dst_ip}:${kv.dst_port} rule=${kv.policy || kv.rule_name || ""}`,
    sourceIp: safeIp(kv.src_ip),
    destinationIp: safeIp(kv.dst_ip),
    port: safePort(kv.dst_port ? parseInt(kv.dst_port) : undefined),
    protocol: safeProto(kv.protocol),
    action: (kv.action || "").toLowerCase(),
    user: safeUser(kv.user),
    rawLine: line,
    parserUsed: "forcepoint",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Hillstone Networks NGFW
//    devid=iSG type=traffic src= srcport= dst= dstport= proto= action=
// ══════════════════════════════════════════════════════════════════════════════
export function parseHillstone(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/hillstone|iSG\d|StoneOS|\bSGA:/i.test(line)
      || (!/src=\S+.*dst=/i.test(line) && !/src-ip=\S+.*dst-ip=/i.test(line))) return null;
  const kv: Record<string, string> = {};
  // StoneOS SGA syslog uses hyphenated keys (src-ip=, dst-port=), the kv
  // form uses plain ones (src=, dstport=) — collect both.
  const re = /([\w-]+)=("[^"]*"|[^\s,]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2].replace(/^"|"$/g, "");
  const action = kv.action || kv.act || "";
  const src = kv.src || kv["src-ip"];
  const dst = kv.dst || kv["dst-ip"];
  const dstPort = kv.dstport || kv["dst-port"];
  const isIps = /type=ips|attack-name=|\bIPS:/i.test(line);
  return {
    timestamp: new Date(),
    source: "hillstone-ngfw",
    level: /deny|block|drop|reset|attack/i.test(action) ? "warn" : "info",
    category: isIps ? "ids" : "firewall",
    message: isIps && kv["attack-name"]
      ? `${action} ${kv["attack-name"]} ${src}->${dst}`
      : `${kv.type || "traffic"} ${action} ${src}->${dst}`,
    sourceIp: safeIp(src),
    destinationIp: safeIp(dst),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    protocol: safeProto(kv.proto),
    action,
    user: safeUser(kv.user),
    rawLine: line,
    parserUsed: "hillstone",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Aruba ClearPass / HPE Aruba Network Access Control
//    date= time= action=Auth.Success username= src_ip= nas_ip= request_policy=
// ══════════════════════════════════════════════════════════════════════════════
export function parseArubaClearPass(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/aruba|clearpass|ArubaOS|HPE.*NAC|HPE.*ClearPass/i.test(line)) return null;
  // ClearPass namespaces every field — Common.Username, Auth.Status,
  // Common.Client-Mac-Address, Common.Error-Description — and `\w+` matches
  // neither the dot nor the hyphen, so the key captured was the trailing
  // fragment ("Username", "Status", "Address") or nothing at all. The result:
  // no user, no verdict, and the raw line as the message on a DENIED 802.1X
  // authentication. Allow the namespace and the hyphen, and index by the last
  // segment so both the plain and the namespaced spellings resolve.
  const kv: Record<string, string> = {};
  const re = /([\w.-]+)=([^\s,;]+)/g;
  let m;
  while ((m = re.exec(line)) !== null) kv[m[1]] = m[2];
  {
    // Index each namespaced key by its last segment too, lower-cased, so
    // Common.Username and username both reach kv.username.
    for (const k of Object.keys(kv)) {
      const tail = k.split(".").pop()!.replace(/-/g, "_").toLowerCase();
      if (tail && kv[tail] === undefined) kv[tail] = kv[k];
    }
    if (kv.status && kv.action === undefined) kv.action = kv.status;
    if (kv.client_mac_address && kv.mac === undefined) kv.mac = kv.client_mac_address;
    if (kv.nas_ip_address && kv.src_ip === undefined) kv.src_ip = kv.nas_ip_address;
    // The failure REASON is a sentence, and the key/value scanner stops at the
    // first space — "Client did not respond to challenge" became "Client",
    // which reads as a different fact. Capture it to the next `Key=` boundary.
    const reason = /\bError-Description=(.+?)(?=,\s*[\w.-]+=|$)/i.exec(line)?.[1]?.trim();
    if (reason) kv.error_description = reason;
  }
  const isFailure = /fail|reject|deny|error/i.test(kv.action || line);
  return {
    timestamp: kv.date && kv.time ? vendorTime(`${kv.date} ${kv.time}`) : new Date(),
    source: "aruba-clearpass",
    level: isFailure ? "warn" : "info",
    category: "authentication",
    message: kv.action
      ? [`ClearPass ${kv.action}`,
         kv.username || kv.user ? `user=${kv.username || kv.user}` : "",
         kv.service ? `service=${kv.service}` : "",
         kv.mac ? `mac=${kv.mac}` : "",
         kv.roles ? `roles=${kv.roles}` : "",
         kv.error_description ? `reason="${kv.error_description}"` : "",
         kv.src_ip ? `nas=${kv.src_ip}` : ""].filter(Boolean).join(" ")
      : line.substring(0, 300),
    sourceIp: safeIp(kv.src_ip || kv.nas_ip || extractIPs(line)[0]),
    protocol: safeProto(kv.request_protocol || "RADIUS"),
    action: isFailure ? "deny" : "allow",
    user: safeUser(kv.username || kv.user),
    rawLine: line,
    parserUsed: "aruba-clearpass",
  };
}

// ══════════════════════════════════════════════════════════════════════════════
// Microsoft IIS — W3C Extended Log Format
//    date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip ... sc-status
// ══════════════════════════════════════════════════════════════════════════════
export function parseIIS(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (line.startsWith("#")) return null; // IIS comment/header lines
  // W3C fields (default ordering, s-sitename omitted by the operator):
  //   date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken
  //
  // sc-status' offset from the START is fragile because cs(User-Agent)
  // is a free-form field that can be ONE token ("Mozilla/5.0") or many
  // when IIS leaves spaces unencoded. The last four fields are always
  // sc-status, sc-substatus, sc-win32-status, time-taken — read sc-status
  // from the END instead of the assumed-fixed index 11.
  const parts = line.split(" ");
  if (parts.length < 12) return null;
  if (!/^\d{4}-\d{2}-\d{2}/.test(parts[0])) return null;
  // Two common W3C field orderings:
  //  default:  date time s-ip method uri query port user c-ip ua ... status ...
  //  full:     date time s-sitename(W3SVCn) s-computername s-ip method uri
  //            query port user c-ip ua referer status sub win32 sc-bytes cs-bytes time-taken
  // Detect the full layout by the W3SVCn site token and shift offsets by 2.
  const off = /^W3SVC\d+$/i.test(parts[2]) ? 2 : 0;
  if (!/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)$/i.test(parts[3 + off] || "")) return null;
  // Default layout: last four fields are sc-status sc-substatus sc-win32-status
  // time-taken. Full layout appends sc-bytes + cs-bytes, so status sits at a
  // fixed offset from the method instead.
  const statusFromEnd = off === 0
    ? parseInt(parts[parts.length - 4])
    : parseInt(parts[11 + off]); // full layout: status follows referer
  const status = Number.isInteger(statusFromEnd) ? statusFromEnd : (parseInt(parts[11 + off]) || 0);
  const method = parts[3 + off], uri = parts[4 + off], query = parts[5 + off] !== "-" ? `?${parts[5 + off]}` : "";
  const clientIp = parts[8 + off], serverIp = parts[2 + off], port = parseInt(parts[6 + off]);
  const user = parts[7 + off] !== "-" ? parts[7 + off] : undefined;
  // cs(User-Agent) is parts[9+off] when emitted as a single + -delimited token.
  // IIS encodes spaces as + so the token never contains whitespace.
  const ua = parts[9 + off] && parts[9 + off] !== "-" ? parts[9 + off].replace(/\+/g, " ") : undefined;
  const fields: Record<string, string | number> = {
    httpMethod: method.toUpperCase(),
    httpStatus: status,
    requestUrl: `${uri}${query}`,
  };
  if (ua) fields.userAgent = ua;
  return {
    timestamp: vendorTime(`${parts[0]}T${parts[1]}Z`),
    source: "iis",
    level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
    category: "webserver",
    message: `${method} ${uri}${query} ${status}`,
    sourceIp: safeIp(clientIp !== "-" ? clientIp : undefined),
    destinationIp: safeIp(serverIp),
    port: safePort(port),
    protocol: "http",
    action: status >= 400 ? "deny" : "allow",
    user: safeUser(user),
    fields,
    rawLine: line,
    parserUsed: "iis",
  };
}
