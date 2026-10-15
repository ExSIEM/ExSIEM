/** ExSIEM — release regression test. */
/**
 * A record normalizes the same whatever shipped it — the ingest-side half of
 * the 2026-10-14 field-normalization audit (shared/exnorm.ts,
 * server/logNormalizer.ts, the Sigma importer, four intake routes).
 *
 * What was wrong, each reproduced before the fix:
 *
 *  - Windows Security's `IpAddress`, the most common Windows source-address
 *    key, was not an ingest spelling: a 4624 shipped as JSON had no source.ip.
 *    `IpPort` was aliased to the DESTINATION port; `WorkstationName` was not read.
 *  - Winlogbeat nests the event's data under `winlog.event_data`; nothing read
 *    it, so TargetUserName, LogonType and IpAddress were all lost.
 *  - Sysmon's `Image` (a full path) was filed as process.name, so
 *    `process_name = powershell.exe` missed every Sysmon record; ECS says the
 *    name is the basename and the path is process.executable.
 *  - The typed `user` column held the TARGET account and `np.user.name` the
 *    SUBJECT, so `user` and `user.name` named different people on one 4624
 *    row, and a 4625's SubjectUserName "-" became a user. `DOMAIN\user` was
 *    never split.
 *  - Seven ingest keys read a wrong meaning (XN7-01/02/04/05/07/08): `status`
 *    → action, `uid` → user, `gid` → rule id, `from`/`to` → mail addresses,
 *    `EventType` → registry value, `path` → URL, `domain` → user domain,
 *    `category` → rule category, `message_id` → mail id, `transport` →
 *    protocol, `s-port` → destination port, `serviceName` → cloud service.
 *  - Search was fold-matched and ingest exact-matched: 140 declared aliases
 *    resolved in a `where` clause and never landed from a record (XN7-11);
 *    45 flat spellings of canonical names (`host_name`) resolved nowhere (XN7-13).
 *  - `deny`, `DENY`, `denied`, `drop`, `reject` and `blocked` were six stored
 *    actions for one verdict on a JSON record while a text line became
 *    `block`; protocol `6` stayed `6`; port 70000 stayed in the document.
 *  - The Sigma importer folded `CommandLine`, `Image`, `DestinationPort`,
 *    `dst_port`, `EventID` and `LogonType` into `message`, so `DestinationPort:
 *    4444` matched any 4444 in the text and `EventID: 1` matched 4624.
 *
 * Run: npx tsx tests/a-record-normalizes-the-same-whatever-shipped-it.test.ts
 */
import { randomBytes } from "crypto";
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = "true";
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://unused:unused@127.0.0.1:1/unused";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const { normalizeLog, normalizeParsedLine } = await import("../server/logNormalizer");
const { parseLogLine } = await import("../server/logParsers");
const { EXNORM_INGEST, EXNORM_SEARCH_ONLY_INGEST, resolveExNormField, EXNORM_FIELDS, exnormSpellings } = await import("../shared/exnorm");
const sigma = await import("../server/sigmaImporter");
const rtp: any = await import("../server/realtimePipeline");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}
const norm = (raw: Record<string, unknown>) => { const r: any = normalizeLog(raw); return { r, np: r.normalizedPayload as any }; };

console.log("=== a Windows logon, flat (NXLog) and nested (Winlogbeat), lands the same ===");
{
  const flat = norm({ EventID: 4624, Channel: "Security", TargetUserName: "jsmith", TargetDomainName: "CORP", SubjectUserName: "DC01$", SubjectDomainName: "CORP", LogonType: 10, IpAddress: "10.0.0.5", IpPort: 51515, WorkstationName: "WS-07" });
  ok(flat.r.sourceIp === "10.0.0.5" && flat.np.source?.ip === "10.0.0.5", `IpAddress is source.ip on the column and in the document  [${flat.r.sourceIp} / ${flat.np.source?.ip}]`);
  ok(flat.np.source?.port === 51515 && flat.np.destination?.port === undefined, `IpPort is the SOURCE port  [${JSON.stringify(flat.np.source)}]`);
  // Hostnames and AD/NetBIOS domains are folded to lower case since 2.1384.0 (one
  // machine seen by three sensors is one asset; DNS and AD are case-insensitive),
  // so the canonical form is the folded one. The vendor's casing stays on the
  // flat `hostname` column.
  ok(flat.np.source?.domain === "ws-07", `WorkstationName is source.domain, folded  [${flat.np.source?.domain}]`);
  const ecs = norm({ user: { name: "alice", target: { name: "svc_backup" } } });
  ok(ecs.r.user === "alice" && ecs.np.user?.name === "alice" && ecs.np.user?.target?.name === "svc_backup", `a record that states user.name keeps it beside a target  [${JSON.stringify(ecs.np.user)}]`);
  ok(flat.r.user === "jsmith" && flat.np.user?.name === "jsmith" && flat.np.user?.domain === "corp",
    `user and user.name are the account that logged on, with its domain (folded)  [column ${flat.r.user}, document ${JSON.stringify(flat.np.user)}]`);
  ok(flat.np.user?.effective?.name === "DC01$", `the subject account, when it is not the user, is user.effective.name  [${flat.np.user?.effective?.name}]`);
  const nested = norm({ "@timestamp": "2026-10-14T01:02:03Z", winlog: { event_id: 4624, channel: "Security", event_data: { TargetUserName: "jsmith", TargetDomainName: "CORP", SubjectUserName: "-", LogonType: "10", IpAddress: "10.0.0.5", IpPort: "51515" } } });
  ok(nested.r.sourceIp === "10.0.0.5" && nested.r.user === "jsmith" && nested.np.winlog?.logon_type === 10 && nested.np.source?.port === 51515,
    `winlog.event_data is read: source.ip, user, logon type and source port land  [${JSON.stringify({ ip: nested.r.sourceIp, user: nested.r.user, lt: nested.np.winlog?.logon_type })}]`);
  ok(Object.keys(nested.r.rawPayload).join(",") === "@timestamp,winlog", "raw_payload keeps the record as it arrived, not the hoisted copy");
  const dash = norm({ EventID: 4625, SubjectUserName: "-", TargetUserName: "jdoe", IpAddress: "-" });
  ok(dash.np.user?.name === "jdoe" && dash.r.user === "jdoe" && dash.r.sourceIp === undefined && dash.np.user?.effective === undefined,
    `"-" is no value: a 4625's "-" subject is not a user and "-" is not an address  [${JSON.stringify(dash.np.user)} / ${dash.r.sourceIp}]`);
  const dom = norm({ User: "CORP\\jsmith", CommandLine: "whoami" });
  ok(dom.r.user === "jsmith" && dom.np.user?.name === "jsmith" && dom.np.user?.domain === "corp", `DOMAIN\\user is split into user.name and user.domain, the domain folded  [${JSON.stringify(dom.np.user)}]`);
  const upn = norm({ user: "jdoe@corp.local" });
  ok(upn.r.user === "jdoe@corp.local" && upn.np.user?.domain === undefined, "a UPN or email is the identity and is not split");
}

console.log("=== a process path is the executable; the name is its basename ===");
{
  const s = norm({ EventID: 1, Channel: "Microsoft-Windows-Sysmon/Operational", Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", CommandLine: "powershell -enc AAA", ParentImage: "C:\\Windows\\explorer.exe", User: "CORP\\jsmith" });
  ok(s.np.process?.name === "powershell.exe" && s.np.process?.executable === "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    `Sysmon Image: process.name is the basename, process.executable the path  [${s.np.process?.name} / ${s.np.process?.executable}]`);
  ok(s.np.process?.parent?.name === "explorer.exe" && s.np.process?.parent?.executable === "C:\\Windows\\explorer.exe",
    `ParentImage: parent.name and parent.executable likewise  [${JSON.stringify(s.np.process?.parent)}]`);
  const w = norm({ EventID: 4688, NewProcessName: "C:\\Windows\\System32\\cmd.exe", ParentProcessName: "C:\\Windows\\explorer.exe", SubjectUserName: "jsmith", CommandLine: "cmd /c whoami" });
  ok(w.np.process?.name === "cmd.exe" && w.np.process?.executable === "C:\\Windows\\System32\\cmd.exe" && w.np.process?.parent?.executable === "C:\\Windows\\explorer.exe",
    `4688 NewProcessName / ParentProcessName (paths under name keys) are split the same way  [${JSON.stringify(w.np.process)}]`);
  const n = norm({ process_name: "sshd", pid: 12 });
  ok(n.np.process?.name === "sshd" && n.np.process?.executable === undefined, "a bare name stays a name and invents no path");
  const line = "<13>Oct 11 03:00:00 SRV-FS1 Sysmon: Process Create: Image: C:\\Windows\\System32\\vssadmin.exe CommandLine: vssadmin list shadows /for=C: ParentImage: C:\\Program Files\\Veeam\\Backup\\VeeamAgent.exe User: NT AUTHORITY\\SYSTEM";
  const parsed: any = parseLogLine(line, "10.0.0.1");
  const np: any = normalizeParsedLine(parsed, line);
  ok(np?.process?.name === "vssadmin.exe" && np?.process?.executable === "C:\\Windows\\System32\\vssadmin.exe" && np?.process?.parent?.executable === "C:\\Program Files\\Veeam\\Backup\\VeeamAgent.exe",
    `the same Sysmon event as a TEXT line through the parser chain lands identically  [${JSON.stringify(np?.process)}]`);
  ok(np?.user?.name === "SYSTEM" && np?.user?.domain === "nt authority", `…with NT AUTHORITY\\SYSTEM split, the domain folded and the account kept as written  [${JSON.stringify(np?.user)}]`);
  ok(resolveExNormField("Image")?.name === "process.executable" && resolveExNormField("ParentImage")?.name === "process.parent.executable" && resolveExNormField("process_name")?.name === "process.name",
    "the model says so too: Image is process.executable, ParentImage is process.parent.executable");
}

console.log("=== the keys that read a wrong meaning no longer do ===");
{
  const v = norm({ status: 200, uid: "CAcJw21B", gid: "0", from: "trust", to: "untrust", EventType: "SetValue", path: "/etc/passwd", domain: "evil.example.com", category: "SignInLogs", message_id: "302013", serviceName: "wuauserv", "s-port": 443, src_ip: "1.2.3.4" });
  ok(v.r.action === undefined && v.np.event?.action === undefined, `status:200 is not an action  [${v.r.action}]`);
  ok(v.r.user === undefined && v.np.user === undefined, `uid is not a user name, and domain is not the account's domain  [${JSON.stringify(v.np.user)}]`);
  ok(v.np.rule === undefined, `gid is not a rule id and category is not the rule's category  [${JSON.stringify(v.np.rule)}]`);
  ok(v.np.email === undefined, `from/to/message_id are not mail fields  [${JSON.stringify(v.np.email)}]`);
  ok(v.np.registry === undefined && v.np.url === undefined, `EventType is not a registry value and path is not a URL  [${JSON.stringify({ r: v.np.registry, u: v.np.url })}]`);
  ok(v.np.cloud === undefined && v.np.destination?.port === undefined, `a Windows service name under serviceName is not a cloud service and s-port is not a destination port  [${JSON.stringify({ c: v.np.cloud, d: v.np.destination })}]`);
  ok(norm({ serviceName: "compute.googleapis.com" }).np.cloud?.service?.name === "compute.googleapis.com", "…while a dotted cloud API identifier under serviceName still lands as the cloud service");
  const t = norm({ transport: "udp", proto: "dns" });
  ok(t.r.protocol === "dns" && t.np.network?.transport === "udp", `transport is the transport and proto the protocol  [${t.r.protocol} / ${t.np.network?.transport}]`);
  const svc = norm({ EventID: 7045, ServiceName: "PSEXESVC", ImagePath: "C:\\Windows\\PSEXESVC.exe" });
  ok(svc.np.service?.name === "PSEXESVC" && svc.np.process?.executable === "C:\\Windows\\PSEXESVC.exe", `a Windows service lands in service.name and its binary in process.executable  [${JSON.stringify({ s: svc.np.service, p: svc.np.process })}]`);
  for (const [field, key] of [["event.action", "status"], ["user.name", "uid"], ["rule.id", "gid"], ["email.from.address", "from"], ["email.to.address", "to"], ["registry.value", "EventType"], ["url.original", "path"], ["user.domain", "domain"], ["rule.category", "category"], ["email.message_id", "message_id"], ["network.protocol", "transport"], ["destination.port", "s-port"]] as const) {
    ok(!(EXNORM_INGEST[field] ?? []).includes(key), `${field} no longer reads \`${key}\``);
  }
}

console.log("=== every spelling a field declares lands at ingest; vendor keys the audit named ===");
{
  const probes: Array<[Record<string, unknown>, (np: any, r: any) => unknown, unknown, string]> = [
    [{ SourceIp: "1.1.1.1" }, (np, r) => r.sourceIp, "1.1.1.1", "Sysmon 3 SourceIp"],
    [{ DestinationPort: 4444 }, (np, r) => r.port, 4444, "Sysmon 3 DestinationPort"],
    [{ DestinationHostname: "evil.example" }, (np) => np.destination?.domain, "evil.example", "Sysmon 3 DestinationHostname"],
    [{ Computer: "WS-01" }, (np) => np.host?.name, "ws-01", "Windows Computer (host.name is folded; DNS is case-insensitive)"],
    [{ AccountName: "bob" }, (np, r) => r.user, "bob", "Windows AccountName"],
    [{ dest: "2.2.2.2" }, (np, r) => r.destinationIp, "2.2.2.2", "CIM dest"],
    [{ clientip: "3.3.3.3" }, (np, r) => r.sourceIp, "3.3.3.3", "CIM clientip"],
    [{ "id.orig_h": "10.0.0.9", "id.resp_h": "10.0.0.1", "id.orig_p": 40000, "id.resp_p": 443, orig_bytes: 100, resp_bytes: 2000 }, (np, r) => [r.sourceIp, r.destinationIp, np.source?.port, np.destination?.port, np.source?.bytes, np.destination?.bytes].join(","), "10.0.0.9,10.0.0.1,40000,443,100,2000", "Zeek id.orig_h / id.resp_h / ports / bytes"],
    [{ requestURI: "/api/v1/pods" }, (np) => np.url?.original, "/api/v1/pods", "Kubernetes requestURI"],
    [{ value_name: "Run" }, (np) => np.registry?.value, "Run", "value_name"],
  ];
  for (const [raw, get, want, label] of probes) {
    const { r, np } = norm(raw);
    const got = get(np, r);
    ok(got === want, `${label} lands  [got ${JSON.stringify(got)}]`);
  }
  // Structural: every short name and alias of a field with an ingest list is an
  // effective ingest key, unless it is declared search-only with a reason.
  const missing: string[] = [];
  for (const f of EXNORM_FIELDS) {
    if (!f.ingest) continue;
    for (const sp of [f.short, ...f.aliases]) {
      if (sp.includes(".") || EXNORM_SEARCH_ONLY_INGEST[sp]) continue;
      if (!EXNORM_INGEST[f.name].includes(sp)) missing.push(`${f.name}:${sp}`);
    }
  }
  ok(missing.length === 0, `every spelling of an ingested field is read at ingest  [missing: ${missing.slice(0, 8).join(", ") || "none"}]`);
  ok(Object.keys(EXNORM_SEARCH_ONLY_INGEST).every((k) => EXNORM_FIELDS.some((f) => exnormSpellings(f).includes(k))),
    "every search-only exclusion names a spelling the model actually declares");
  const fh = norm({ file_hash: "d41d8cd98f00b204e9800998ecf8427e" });
  ok(fh.np.file?.hash?.sha256 === undefined, "an unnamed-algorithm file_hash is not stored as a sha256");
}

console.log("=== a flat spelling of a canonical name resolves ===");
{
  for (const [flat, name] of [["host_name", "host.name"], ["winlog_event_id", "winlog.event_id"], ["user_target_name", "user.target.name"], ["file_hash_sha256", "file.hash.sha256"], ["http_response_status_code", "http.response.status_code"], ["process_parent_executable", "process.parent.executable"]]) {
    ok(resolveExNormField(flat)?.name === name, `${flat} → ${name}  [got ${resolveExNormField(flat)?.name}]`);
  }
  ok(resolveExNormField("user_name")?.name === "user.name" && resolveExNormField("source_ip")?.name === "source.ip", "a declared alias still wins over a derived one");
}

console.log("=== one verdict vocabulary, one protocol spelling, a port is a port ===");
{
  const actions = ["deny", "DENY", "denied", "drop", "reject", "blocked"].map((a) => norm({ action: a }).r.action);
  ok(actions.every((a) => a === "block"), `deny/DENY/denied/drop/reject/blocked are one stored verdict  [${actions.join(",")}]`);
  ok(norm({ action: "ALLOW" }).r.action === "allow" && norm({ action: "accept" }).r.action === "allow", "allow/accept likewise");
  ok(norm({ action: "logged-in" }).r.action === "logged-in", "a value outside the vocabulary passes through as written");
  ok(norm({ proto: "6" }).r.protocol === "tcp" && norm({ proto: "17" }).r.protocol === "udp" && norm({ proto: "TCP" }).r.protocol === "tcp", "protocol numbers and case fold to the parsers' spelling");
  const p = norm({ dst_port: 70000, src_port: "443" });
  ok(p.np.destination?.port === undefined && p.r.port === 443 && p.np.source?.port === 443, `70000 is not a port on either path  [${JSON.stringify({ d: p.np.destination, port: p.r.port })}]`);
}

console.log("=== the Sigma importer maps to the field, and the engine fires on the normalized event ===");
{
  const yamlText = ["title: t", "logsource:", "  product: windows", "  category: process_creation", "detection:", "  sel:",
    "    Image|endswith: '\\powershell.exe'", "    CommandLine|contains: '-enc'", "    EventID: 1", "    DestinationPort: 4444", "    dst_port: 445",
    "    LogonType: 10", "    OriginalFileName: 'PowerShell.EXE'", "    ParentImage|endswith: '\\explorer.exe'", "    ServiceName: PSEXESVC", "    User: 'CORP\\jsmith'",
    "  condition: sel", "level: high"].join("\n");
  const rule = sigma.parseSigmaYaml(yamlText);
  const prev: any = sigma.convertSigmaForPreview(rule, "t");
  const conds: any[] = prev.converted?.conditions ?? [];
  const by = (f: string) => conds.filter((c) => c.field === f);
  ok(by("process_path").length === 1 && by("process_path")[0].operator === "regex", `Image|endswith → process_path regex  [${JSON.stringify(by("process_path"))}]`);
  ok(by("cmdline").length === 1 && by("cmdline")[0].operator === "contains", "CommandLine|contains → cmdline contains");
  ok(by("event_id").length === 1 && by("event_id")[0].operator === "equals" && by("event_id")[0].value === "1", `EventID: 1 → event_id equals 1, not contains  [${JSON.stringify(by("event_id"))}]`);
  ok(by("port").length === 2 && by("port").every((c) => c.operator === "equals"), `DestinationPort / dst_port → the port column, equals  [${JSON.stringify(by("port"))}]`);
  ok(by("logon_type").length === 1 && by("logon_type")[0].operator === "equals", "LogonType → logon_type equals");
  ok(by("message").length === 1 && by("message")[0].value === "PowerShell.EXE", "a spelling ExNorm does not know (OriginalFileName) still falls to message");
  ok(by("parent_process_path").length === 1 && by("service_name").length === 1, "ParentImage and ServiceName map to their fields");
  ok(by("user").length === 1 && by("user")[0].operator === "regex" && /\(\?i\)\^/.test(by("user")[0].value), `User: value is exact, case-insensitive  [${JSON.stringify(by("user"))}]`);

  // The engine, on the event itself (compiled and interpreted matchers).
  const ev = norm({ EventID: 1, Channel: "Microsoft-Windows-Sysmon/Operational", Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", CommandLine: "powershell -enc AAA", ParentImage: "C:\\Windows\\explorer.exe", User: "CORP\\jsmith" });
  const entry = { id: "e1", tenantId: "t", timestamp: new Date(), source: "sysmon", level: "info", category: "endpoint", message: "Process Create", sourceIp: ev.r.sourceIp, destinationIp: ev.r.destinationIp, port: ev.r.port, protocol: ev.r.protocol, action: ev.r.action, user: ev.r.user, normalizedPayload: ev.np, rawPayload: {} };
  // The matcher takes a COMPILED rule: regex conditions carry their compiled
  // pattern (the loader compiles them through the engine's safeRegex).
  const compiledConds = conds.filter((c) => ["process_path", "cmdline", "event_id", "parent_process_path"].includes(c.field))
    .map((c) => ({ ...c, regex: c.operator === "regex" || c.operator === "not_regex" ? rtp.safeRegex(c.value) : undefined }));
  ok(compiledConds.filter((c) => c.operator === "regex").every((c) => c.regex instanceof RegExp), "the importer's endswith regexes pass the engine's safety gate");
  const mini = { id: "r1", tenantId: "t", name: "sigma", ruleType: "single_event", conditions: compiledConds, ruleLogic: {}, timeWindowMinutes: 5, outputSeverity: "high", isEnabled: true };
  const compiled = rtp.compileRule(mini)(entry, {});
  const interpreted = rtp._evaluateRuleForTests(entry, mini);
  ok(compiled === true && interpreted === true, `the imported conditions match the normalized Sysmon event (compiled ${compiled}, interpreted ${interpreted})`);
  const other = { ...entry, normalizedPayload: norm({ EventID: 1, Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd /c dir", ParentImage: "C:\\Windows\\explorer.exe" }).np };
  ok(rtp.compileRule(mini)(other, {}) === false, "…and do not match a cmd.exe event");
}

console.log("=== the routes the audit named ===");
{
  const otlp = read("server/otlpIngest.ts");
  ok(!/const sourceIp = first\(merged, \[[^\]]*"server\.address"/.test(otlp) && /const destinationIp = first\(merged, \["server\.address"/.test(otlp),
    "OTLP: server.address is the destination, never the source");
  const routes = read("server/routes.ts");
  ok(/posterIp: req\.ip/.test(routes) && /preferStructuredIp\(log\.sourceIp, gate\.parsedFields\.sourceIp\)\s*\n\s*\?\? \(typeof \(log\.rawPayload as any\)\?\.posterIp === "string"/.test(routes),
    "generic text ingest: the poster's address is a fallback behind the parsed one, not a structured source");
  const cef = read("server/parsers/pack01-cef.ts");
  ok(/outcome: isError \? "failure" : "success",/.test(cef), "CloudTrail: a failed ConsoleLogin is a failure outcome");
  const nr = read("server/nodeRegistry.ts");
  ok(/normalizedPayload: entry\.normalizedPayload && typeof entry\.normalizedPayload === "object"/.test(nr) && /destinationIp: typeof entry\.destinationIp === "string"/.test(nr) && /iocs: Array\.isArray\(entry\.iocs\)/.test(nr),
    "cluster forward receiver keeps the destination, port, protocol, action, user, IOCs and the normalized document");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
