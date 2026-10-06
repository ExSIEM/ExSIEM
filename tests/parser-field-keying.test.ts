/**
 * A parser that renders a field into `message` and sets no COLUMN is invisible
 * to every threshold, groupBy and uniqueField rule keyed on it.
 *
 * The parser verification ledger (`npm run parsers:ledger`) grades a parser
 * THIN when it parses a corpus line and yields nothing a field-keyed rule can
 * use, and separately reports which fields were present in the raw line and
 * dropped. That report is a lead, not a verdict — some lines really do carry
 * only text. This file pins the ones that were CONFIRMED against the vendor's
 * actual schema and fixed, so the fix cannot silently regress.
 *
 * These were not one bug repeated. The distinct shapes:
 *
 *   • WRONG FIELD NAME — the parser read a generic `src_ip` the vendor never
 *     emits. Shodan calls it `ip_str`, Censys `censys_ip`, GreyNoise `ip`,
 *     Signal Sciences `remoteIP`, Fastly `client_ip`, Doppler `ip`, Dragos
 *     `src_ip` (vs the `ip` that was read), Varonis camelCases everything.
 *   • READ, THEN DISCARDED — the value is computed into a local, used to pick
 *     `level` or built into the message, and then set as no field: OpsGenie's
 *     `action`, Checkov's `result`, Avast's `action`, Prisma Access's `action`,
 *     GHAS's `alertType`. Area1 and Vade go further and compute `sender` into a
 *     local that is never referenced at all.
 *   • WRONG NESTING LEVEL — Macie arrives in an EventBridge envelope and the
 *     parser read the top level, so `message` was the empty string on every
 *     finding. Censys ASM hides the port under `data`, the address under
 *     `entity`. Chronicle's `principal.ip` is a REPEATED field (`["10.4.0.21"]`)
 *     so safeIp() got an array and returned undefined.
 *   • RENDERED-ONLY INDICATORS — MISP, Anomali and X-Force each print the
 *     indicator into the message and key it nowhere, so an imported feed could
 *     not be joined against a single observed connection.
 *
 * The negative half of this file matters as much as the positive half: several
 * fields were deliberately left unset because setting them would be wrong, and
 * those decisions are pinned too.
 *
 * Run:  npx tsx tests/parser-field-keying.test.ts
 *
 * Stump Industries, LLC
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));

/** Assertions are on the TYPED COLUMN, never on message text — the whole point
 *  is that a rule can key on it, and `message` is exactly what it could not. */
type Expect = Record<string, string | number>;
// A domain-qualified principal (`CORP\\mallory`) is split at ingest by
// server/parsers/identityHygiene.ts: `user` keeps the account and the domain
// moves to `fields.userDomain`, so one person is one grouping key wherever the
// directory was or was not reported. Cases that carry a qualified user expect
// both halves, through the dotted key `at()` already resolves.

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");

  const dir = join(here, "fixtures", "parser-corpus");
  const byLabel = new Map<string, string>();
  const allByLabel = new Map<string, string[]>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let entries: any[];
    try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    if (!Array.isArray(entries)) continue;
    for (const e of entries) {
      if (!e?.label || !e?.line) continue;
      if (!byLabel.has(e.label)) byLabel.set(e.label, e.line);
      allByLabel.set(e.label, [...(allByLabel.get(e.label) ?? []), e.line]);
    }
  }
  // `fields.senderAddress` and the like: a dotted key reaches into the parsed
  // record, so a case can pin where the attacker address went once it is no
  // longer the principal.
  const at = (o: any, k: string): any => k.split(".").reduce((a, seg) => (a == null ? undefined : a[seg]), o);
  const pick = (label: string, contains?: string) =>
    contains ? (allByLabel.get(label) ?? []).find((l) => l.includes(contains)) : byLabel.get(label);

  // ── Cases driven by the REAL corpus line, by label ───────────────────────
  // A corpus label names one fixture FILE (enforced by
  // tests/repo-integrity.test.ts — "fastly-waf-block" once named both a syslog
  // line and a JSON one, and `readdirSync` order decided which you got), but a
  // single file may still carry several lines under one label, so a case may
  // pin the variant it means with `contains`. Note also that `action` is
  // NORMALISED downstream
  // ("reject"/"blocked"/406 → "block", "PASSED" → "allow"); the expectations
  // below are the post-normalisation values, which is what a rule sees.
  const CORPUS_CASES: Array<{ label: string; contains?: string; parser: string; expect: Expect; why: string }> = [
    { label: "shodan-monitor", parser: "parseShodanMonitorJson",
      expect: { sourceIp: "203.0.113.9", port: 9200 },
      why: "Shodan Monitor keys the exposed host and port — the parser read a `src_ip` that is not in Shodan's schema, so an open-Elasticsearch alert named no host" },
    { label: "censys-exposure", parser: "parseCensysJson",
      expect: { sourceIp: "203.0.113.9", port: 3389 },
      why: "Censys keys the exposed host and port — the gate admitted the line ON `censys_ip` and the body then dropped that very field" },
    { label: "greynoise-context", parser: "parseGreyNoiseIntelligenceJson",
      expect: { sourceIp: "203.0.113.9" },
      why: "GreyNoise keys the scanned address, which it names `ip`" },
    { label: "parseCensysAsmB240Json", parser: "parseCensysAsmB240Json",
      expect: { sourceIp: "203.0.113.77", port: 3389, protocol: "rdp", action: "RISK_OPENED" },
      why: "Censys ASM keys the exposed asset, port and protocol — all nested under entity/data, none of which was read" },
    { label: "doppler-secret-read", parser: "parseDopplerSecretsJson",
      expect: { sourceIp: "203.0.113.9", user: "mallory@corp.com", action: "secret.read" },
      why: "a production secret read by a non-deploy principal keys the actor and the IP — Doppler names them `actor` and `ip`, neither of which the parser looked for" },
    { label: "parseTrellixATDJson", parser: "parseTrellixATDJson",
      expect: { destinationIp: "203.0.113.190", port: 443 },
      why: "the sandbox's C2 observation survives as a DESTINATION — the detonation reached out to it, so filing it as sourceIp would invert the direction" },
    { label: "gen-kyverno-json", parser: "parseKubeArmorJson",
      expect: { action: "block", user: "system:serviceaccount:kube-system:attacker" },
      why: "an admission BLOCK keys the verdict and the requesting service account — action was rendered into the message and set as no field" },
    { label: "gen-parseTraceeB167Json", parser: "parseTraceeB167Json",
      expect: { hostname: "node-1" },
      why: "Tracee spells it `hostName`; the gate already tested for that exact key while the body looked only for `hostname`, so no syscall event named its node" },
    { label: "parseWindowsPowerShellJson", parser: "parseWindowsPowerShellJson",
      expect: { user: "jdoe", hostname: "WKS-4412.corp.example.com", destinationIp: "203.0.113.66" },
      why: "NXLog emits AccountName/Hostname, not UserName/Computer — so a 4104 downloader named no user, and every host in the estate collapsed into the literal source \"powershell\"" },
    { label: "misp-event-emotet", parser: "misp",
      expect: { destinationIp: "91.240.118.168" },
      why: "MISP's own attribute type says `ip-dst`, so the indicator lands as a destination rather than being flattened into sourceIp" },
    { label: "anomali-threatstream-ip", parser: "anomali-json",
      expect: { sourceIp: "193.42.33.19" },
      why: "an itype of `mal_ip` means the observable IS an address; it was printed into the message and keyed nowhere" },
    { label: "signalsciences-waf", parser: "parseSignalSciencesB218Json",
      expect: { sourceIp: "203.0.113.9", action: "block", hostname: "www-prod" },
      why: "Signal Sciences names the client `remoteIP` and signals enforcement with agentResponseCode 406 — a WAF feed with no attacker IP is the one thing a WAF feed must not be" },
    { label: "fastly-waf-block", contains: "fastly_waf_rule_id", parser: "parseFastlyWafB218Json",
      expect: { sourceIp: "203.0.113.9", action: "block" },
      why: "Fastly names the client `client_ip`, and the gate admitted the line on the very `fastly_waf_action` the body dropped" },
    { label: "varonis-dfir", parser: "parseVaronisB227Json",
      expect: { user: "mallory", "fields.userDomain": "CORP", hostname: "FIN-WS-014", action: "Read" },
      why: "Varonis' alert API is camelCase; reading only snake_case left an insider-threat alert with an EMPTY message, no user and no device" },
    { label: "dragos-ot-threat", parser: "parseDragosJson",
      expect: { sourceIp: "10.30.1.5", destinationIp: "10.30.4.11", protocol: "ethernet/ip", hostname: "PLC-Line-3" },
      why: "Dragos emits src_ip/dst_ip while the parser read `ip`/`source_ip`, so an ICS detection naming both ends of a PLC conversation carried neither" },
    { label: "opsgenie-webhook-legit (tightened gate: alert wrapper still routes)", parser: "opsgenie-json",
      expect: { action: "Create" },
      why: "the alert lifecycle (Create/Acknowledge/Close) is read into a local and discarded — without it time-to-acknowledge cannot be measured at all" },
    { label: "github-advanced-security", parser: "github-advanced-security-json",
      expect: { action: "created", application: "acme/payments-api" },
      why: "a NEW critical code-scanning finding and one being closed out differed only in message text" },
    { label: "agari-dmarc-reject-json", parser: "parseAgariEmailJson",
      expect: { action: "block" },   // normalised downstream from "reject"
      why: "policy_action is the outcome of a DMARC evaluation — \"how many did we reject for this domain\" could not be asked" },
    // d14fe1c1: on an email detection the PRINCIPAL is the recipient inside
    // the organisation; the sender of a phish is the attacker and goes to
    // fields.senderAddress, never to `user` (tests/email-principal-is-the-
    // recipient pins both halves). These flat records carry no recipient, so
    // `user` is empty — what this once pinned (user = the attacker) was the
    // defect that commit removed, and this gate went red behind an earlier
    // failing step without anyone seeing it.
    { label: "area1-malicious-json", parser: "parseArea1EmailJson",
      expect: { action: "MALICIOUS", user: "", "fields.senderAddress": "attacker@evil.io" },
      why: "`sender` was once computed into a local that is never referenced; the verdict reaches action and the attacker reaches fields.senderAddress, not the principal column" },
    { label: "vade-phishing-json", parser: "parseVadeSecureJson",
      expect: { action: "block", user: "", "fields.senderAddress": "attacker@evil.io" },
      why: "same plumbing as Area1: verdict on action, attacker on fields.senderAddress, no principal invented from the sender" },
    { label: "stackrox-acs-json", parser: "stackrox-acs-json",
      expect: { application: "prod-payments/payments-api", hostname: "prod-east-1" },
      why: "\"which cluster is violating this policy, and how often\" needed a substring search of the message" },
    { label: "terrascan-json", parser: "terrascan-json",
      expect: { application: "customer_exports" },
      why: "the violated resource is the only thing you can remediate" },
    { label: "parseAwsMacieExtJson", parser: "parseAwsMacieExtJson",
      expect: { application: "exampleco-customer-exports", action: "SensitiveData:S3Object/Personal" },
      why: "Macie arrives in an EventBridge envelope; reading the top level made `message` the EMPTY STRING on every finding" },
    { label: "aws-devops-guru-json", parser: "aws-devops-guru-json",
      expect: { action: "NEW_INSIGHT" },
      why: "messageType separates an opening incident from a resolving one and was not read at all, so the feed could never be closed out" },
    { label: "gen-checkov-json", parser: "checkov-json",
      expect: { action: "allow", application: "aws_s3_bucket.logs" },   // normalised downstream from "PASSED"
      why: "`result` drives `level` and was set as no field, so an IaC feed could not be filtered to just the failures" },
    { label: "chef-inspec-json", parser: "chef-inspec-json",
      expect: { application: "cis-ubuntu2204-level1-server" },
      why: "compliance drift is only actionable per profile" },
    { label: "parseBrakemanJson", parser: "parseBrakemanJson",
      expect: { application: "/srv/apps/storefront" },
      why: "the scanned application is the dimension every AppSec report groups by" },
    { label: "gen-checkly-json", parser: "checkly-json",
      expect: { action: "passing" },
      why: "Checkly reports the outcome as `result`; reading only `status` meant every result was \"unknown\" and a FAILING monitor was logged as info" },
  ];

  console.log("\n=== the field a rule keys on reaches a typed column ===");
  for (const c of CORPUS_CASES) {
    const line = pick(c.label, c.contains);
    if (!line) { ok(false, `corpus line "${c.label}" is present (it is what makes this a test rather than an assertion)`); continue; }
    let p: any = null;
    try { p = (parseLogLine as any)(line); } catch { /* fall through */ }
    if (!p) { ok(false, `${c.label} still parses`); continue; }
    if (p.parserUsed !== c.parser) {
      ok(false, `${c.label} still routes to ${c.parser} (got ${p.parserUsed}) — a routing change invalidates the rest of this case`);
      continue;
    }
    const wrong = Object.entries(c.expect).filter(([k, v]) =>
      typeof v === "number" ? at(p, k) !== v : String(at(p, k) ?? "").toLowerCase() !== String(v).toLowerCase());
    ok(wrong.length === 0,
      `${c.parser}: ${c.why}` + (wrong.length ? `  [got ${wrong.map(([k]) => `${k}=${JSON.stringify(at(p, k))}`).join(", ")}]` : ""));
  }

  // ── RICH is a floor, not a clean bill of health ──────────────────────────
  // The ledger only ever inspected THIN parsers for dropped fields, so a parser
  // that set ONE field and dropped four was graded RICH and never looked at
  // again. These were invisible until the drop check was extended to every
  // parser; each is the same defect as a THIN parser dropping its only field,
  // just quieter.
  const PARTIAL_CASES: Array<{ label: string; contains?: string; parser: string; expect: Expect; why: string }> = [
    { label: "sysmon-dns-query-eid22-json", parser: "parseSysmonJson",
      expect: { destinationIp: "91.240.118.168", hostname: "WKS-SYSMON-09", user: "dwhite", "fields.userDomain": "CORP" },
      why: "Sysmon event 22 (DnsQuery) has no DestinationIp — the answer is in `QueryResults` (\"91.240.118.168;\"), which was never read, so a DNS query to a C2 domain reached the database with the resolved address discarded" },
    { label: "parseJuniperSRXJson", parser: "parseJuniperSRXJson",
      expect: { hostname: "srx-edge-01", sourceIp: "203.0.113.45", port: 445 },
      why: "the SRX that made the decision was in the line under the literal key `hostname` and was dropped, so a multi-firewall estate could not tell which device denied the flow" },
    { label: "parseTwingateJson", parser: "parseTwingateJson",
      expect: { sourceIp: "203.0.113.77", hostname: "areyes-mbp", application: "postgres-prod-01" },
      why: "a ZTNA denial is investigated by where it came from and which device — Twingate names them `client_ip` and `device_name`, and neither was read" },
    { label: "parseNucleiJson", parser: "parseNucleiJson",
      expect: { destinationIp: "10.30.4.11", port: 443, hostname: "intranet.corp.example.com" },
      why: "`host` is the NAME and `ip`/`port` the address it resolved to; only the name was read, so a critical Log4Shell finding could not be joined against any network record" },
    { label: "envoy-access-200", parser: "envoy",
      expect: { sourceIp: "10.0.0.1", destinationIp: "10.0.0.5", port: 8080, hostname: "api.example.com" },
      why: "only the request line and status were parsed, so a service-mesh access log named neither who called nor which service answered" },
    { label: "cortex-xdr", parser: "cortex-xdr",
      expect: { sourceIp: "10.44.2.117", hostname: "FIN-WS-2214" },
      why: "the Cortex alert export emits `host_ip` as a REPEATED field and carries no action_remote_ip, so a BLOCKED WildFire alert had no address at all — the same array trap as Chronicle, in a second parser" },
    // ── Network events that named a destination PORT and dropped it ────────
    // Found by sweeping the whole corpus for records that spell a destination
    // port (`dstport` / `dstPort` / `destinationPort` / `dest_port`) and come
    // back with `port` unset. Four parsers did; a port-less network record
    // cannot answer "which service did this reach", which is the entire reason
    // the feed is shipped. Stump Industries, LLC
    { label: "parseAWSTransitGatewayLogsJson", parser: "parseAWSTransitGatewayLogsJson",
      expect: { sourceIp: "10.20.3.17", destinationIp: "10.60.9.42", port: 443, protocol: "tcp" },
      why: "a Transit Gateway flow record names both ports and the protocol and read neither — AWS spells them `srcport`/`dstport` with no separator, so a cross-VPC flow could not be joined to the service it reached" },
    { label: "parseSentinelOneDeepVizJson", parser: "parseSentinelOneDeepVizJson",
      expect: { sourceIp: "10.22.8.41", destinationIp: "203.0.113.90", port: 443 },
      why: "an \"IP Connect\" Deep Visibility event IS a network event; `dstPort` sat in the record and was dropped, so powershell.exe reaching 203.0.113.90 looked like every other outbound connection by that process" },
    { label: "parsePaloAltoPanoramaJson", parser: "parsePaloAltoPanoramaJson",
      expect: { sourceIp: "203.0.113.145", destinationIp: "10.14.22.30", port: 443, protocol: "tcp" },
      why: "Panorama's THREAT record names the destination port and protocol, so a vulnerability hit on an inbound web rule could not say which listener it reached" },
    { label: "sentinelone-firewall-control", parser: "sentinelone",
      expect: { sourceIp: "10.12.13.14", destinationIp: "45.83.64.9", port: 3389, protocol: "tcp" },
      why: "a firewallControl event rides the same parser as the threat exports and its peer and port were dropped — \"block outbound RDP\" could be neither joined to the connection it blocked nor counted per destination port" },
  ];
  console.log("\n=== RICH parsers that were still dropping a field in the line ===");
  for (const c of PARTIAL_CASES) {
    const line = pick(c.label, c.contains);
    if (!line) { ok(false, `corpus line "${c.label}" is present`); continue; }
    let p: any = null;
    try { p = (parseLogLine as any)(line); } catch { /* fall through */ }
    if (!p) { ok(false, `${c.label} still parses`); continue; }
    if (p.parserUsed !== c.parser) { ok(false, `${c.label} routes to the expected parser — wanted ${c.parser}, got ${p.parserUsed}`); continue; }
    const wrong = Object.entries(c.expect).filter(([k, v]) =>
      typeof v === "number" ? at(p, k) !== v : String(at(p, k) ?? "").toLowerCase() !== String(v).toLowerCase());
    ok(wrong.length === 0,
      `${c.parser}: ${c.why}` + (wrong.length ? `  [got ${wrong.map(([k]) => `${k}=${JSON.stringify(at(p, k))}`).join(", ")}]` : ""));
  }
  const PARTIAL_CASES_2: Array<{ label: string; parser: string; expect: Expect; why: string }> = [
    { label: "elastic-agent-winlog", parser: "parseWindowsLogonJson",
      expect: { action: "fail", user: "amcguire", "fields.userDomain": "CORP", sourceIp: "10.44.2.117" },   // normalised downstream from "failure"
      why: "4624-vs-4625 is the most rule-carrying distinction in Windows, and the outcome was set as no field — every brute-force and spray rule keyed on `action` was blind to parsed Windows security logs" },
    { label: "mvision-casb-share", parser: "parseMcAfeeMvisionCasbJson",
      expect: { action: "block", application: "Box" },
      why: "on a CASB the one question that matters is whether the external share was actually stopped; `action` was built into the message and keyed nowhere" },
    // Pinned to parseRSANetWitnessJson when this was written, because that is
    // what an Asimily line fell THROUGH to. A dedicated asimily-json parser has
    // since been added and the line routes there correctly — the device is keyed,
    // which is what this case is actually about. The stale parser name was the
    // suite's one permanently-red assertion (Build 53 audit noted it as such);
    // the field expectation below is unchanged and passes.
    { label: "gen-asimily-json", parser: "asimily-json",
      expect: { hostname: "BD-Alaris-8015" },
      why: "an infusion pump contacting an unapproved endpoint is only actionable if you can say WHICH pump — the device was message-only" },
    { label: "tenable-cloud-vuln-critical", parser: "tenable-cloud",
      expect: { port: 22, protocol: "tcp", hostname: "web-04.corp.example" },
      why: "Tenable nests the affected service under `port: {port, protocol}`, so \"regreSSHion on 22/tcp\" arrived without the port — the field that says which listener to patch" },
    { label: "cisco-wlc", parser: "cisco-wlc-json",
      expect: { action: "deauthenticated", hostname: "AP-FL4-NW-07" },
      why: "repeated deauth is the signature of an evil twin or a jamming attack, and `result` — the whole event on a wireless controller — could not be counted per AP" },
  ];
  for (const c of PARTIAL_CASES_2) {
    const line = pick(c.label);
    if (!line) { ok(false, `corpus line "${c.label}" is present`); continue; }
    let p: any = null;
    try { p = (parseLogLine as any)(line); } catch { /* fall through */ }
    if (!p) { ok(false, `${c.label} still parses`); continue; }
    if (p.parserUsed !== c.parser) { ok(false, `${c.label} routes to the expected parser — wanted ${c.parser}, got ${p.parserUsed}`); continue; }
    const wrong = Object.entries(c.expect).filter(([k, v]) =>
      typeof v === "number" ? at(p, k) !== v : String(at(p, k) ?? "").toLowerCase() !== String(v).toLowerCase());
    ok(wrong.length === 0,
      `${c.parser}: ${c.why}` + (wrong.length ? `  [got ${wrong.map(([k]) => `${k}=${JSON.stringify(at(p, k))}`).join(", ")}]` : ""));
  }
  const PARTIAL_CASES_3: Array<{ label: string; parser: string; expect: Expect; why: string }> = [
    // destinationIp, not sourceIp. A Nessus finding says "this asset has this
    // weakness": the scanned host is the SUBJECT, never the origin of traffic,
    // and filing it as a source put every scanned box in the estate into
    // source-IP aggregation as though it had originated something. That
    // direction was corrected in parseNessusScan (and already held in the
    // Dragos, nmap and Asimily parsers); this expectation was left behind and
    // asserted the inversion. What the case is actually for — the affected
    // service reaching port/protocol — is unchanged.
    { label: "nessus-scan", parser: "nessus",
      expect: { port: 1521, protocol: "tcp", destinationIp: "10.20.8.44", hostname: "db-ora-03.corp.example" },
      why: "the affected service was in the line and dropped, so a finding could not be joined to the listener it is about — the same gap already fixed in parseTenableCloud, in the other Nessus shape" },
    { label: "google-cloud-ids", parser: "google-cloud-ids-json",
      expect: { port: 443, protocol: "tcp", sourceIp: "10.44.2.117", destinationIp: "203.0.113.45" },
      why: "a CRITICAL command-and-control finding named both endpoints and neither the port nor the transport — the two things needed to pivot to the firewall record for the same flow" },
    { label: "kms-aws-key-audit", parser: "parseAWSKMSJson",
      expect: { user: "arn:aws:iam::111:user/mallory", action: "Decrypt" },
      why: "KMS audit records name the caller in `principal`; none of user/username/userIdentity.userName appears, so a Decrypt against a restricted CMK identified nobody" },
    { label: "cisco-securex", parser: "cisco-securex",
      expect: { action: "malicious", sourceIp: "203.0.113.45", application: "Talos Intelligence" },
      why: "the disposition IS the judgement — \"malicious\" vs \"clean\" is the entire content of a SecureX verdict — and an intel feed could not be filtered to the malicious half" },
    { label: "manageengine-adaudit-lockout", parser: "manageengine",
      expect: { sourceIp: "10.77.3.2", hostname: "DC02", user: "jdoe", action: "fail" },
      why: "ADAudit Plus writes Status=/From=/On=, not action=/src_ip=/computer= — so an ACCOUNT LOCKOUT arrived with no outcome, no origin address and no domain controller" },
    { label: "grafana-loki-json", parser: "grafana-loki-json",
      expect: { sourceIp: "203.0.113.77", destinationIp: "10.4.2.19", port: 8080 },
      why: "Loki labels describe the SHIPPER; the request lives inside the entry text, so the most common real use of Loki — shipping nginx logs — produced records with no client and no upstream at all" },

  ];
  console.log("\n=== partial droppers, round three ===");
  for (const c of PARTIAL_CASES_3) {
    const line = pick(c.label);
    if (!line) { ok(false, `corpus line "${c.label}" is present`); continue; }
    let p: any = null;
    try { p = (parseLogLine as any)(line); } catch { /* fall through */ }
    if (!p) { ok(false, `${c.label} still parses`); continue; }
    if (p.parserUsed !== c.parser) { ok(false, `${c.label} routes to the expected parser — wanted ${c.parser}, got ${p.parserUsed}`); continue; }
    const wrong = Object.entries(c.expect).filter(([k, v]) =>
      typeof v === "number" ? at(p, k) !== v : String(at(p, k) ?? "").toLowerCase() !== String(v).toLowerCase());
    ok(wrong.length === 0,
      `${c.parser}: ${c.why}` + (wrong.length ? `  [got ${wrong.map(([k]) => `${k}=${JSON.stringify(at(p, k))}`).join(", ")}]` : ""));
  }
  const PARTIAL_CASES_4: Array<{ label: string; parser: string; expect: Expect; why: string }> = [
    { label: "parseCheckPointExtJson", parser: "parseCheckPointExtJson",
      expect: { action: "block", port: 443, protocol: "tcp", sourceIp: "10.12.44.19", destinationIp: "203.0.113.88" },   // normalised downstream from "Prevent"
      why: "Check Point names the DESTINATION port `service` and the source port `s_port` — names no generic reader would try — and `action` (the Threat Prevention verdict) was set as no field, so an Anti-Bot record could not say whether the Emotet callback was stopped" },
    { label: "parseCiscoIdsB239Json", parser: "parseCiscoIdsB239Json",
      expect: { port: 443, protocol: "tcp", action: "block", sourceIp: "203.0.113.66" },
      why: "a Log4Shell attempt Blocked on 10.0.4.21:443 could not name the port it was aimed at, so the intrusion event could not be joined to the web server's own logs for the same request" },
    { label: "parseFortiNACJson", parser: "parseFortiNACJson",
      expect: { hostname: "LAPTOP-J4KD91", user: "a.reyes", sourceIp: "10.18.40.112" },
      why: "\"Host Isolated\" is an event ABOUT a host and FortiNAC names it `hostName` — dropped, so a quarantine could not be joined to the endpoint's own telemetry" },
    { label: "pam-cyberark-pta", parser: "parseCyberArkPTAJson",
      expect: { user: "root", hostname: "db01.corp.local", sourceIp: "203.0.113.9" },
      why: "\"Suspected credential theft\" is an alert ABOUT an account, and PTA names it `account` — so the highest-severity event a PAM deployment can raise named neither the stolen account nor the machine it was used against" },
    { label: "nagios-service", parser: "nagios",
      expect: { destinationIp: "10.20.8.44", port: 1521, hostname: "db-ora-03" },
      why: "Nagios plugin output states the endpoint that actually failed, and it was dropped — so a monitoring alert could not be correlated with the firewall record for the same refused connection, which is the main reason to ship Nagios into a SIEM" },
  ];
  console.log("\n=== partial droppers, round four ===");
  for (const c of PARTIAL_CASES_4) {
    const line = pick(c.label);
    if (!line) { ok(false, `corpus line "${c.label}" is present`); continue; }
    let p: any = null;
    try { p = (parseLogLine as any)(line); } catch { /* fall through */ }
    if (!p) { ok(false, `${c.label} still parses`); continue; }
    if (p.parserUsed !== c.parser) { ok(false, `${c.label} routes to the expected parser — wanted ${c.parser}, got ${p.parserUsed}`); continue; }
    const wrong = Object.entries(c.expect).filter(([k, v]) =>
      typeof v === "number" ? at(p, k) !== v : String(at(p, k) ?? "").toLowerCase() !== String(v).toLowerCase());
    ok(wrong.length === 0,
      `${c.parser}: ${c.why}` + (wrong.length ? `  [got ${wrong.map(([k]) => `${k}=${JSON.stringify(at(p, k))}`).join(", ")}]` : ""));
  }
  {
    // Nagios output that merely mentions a dotted quad must not manufacture one.
    const prose: any = (parseLogLine as any)(
      "[1786198951] SERVICE ALERT: web-01;HTTP;WARNING;HARD;1;HTTP WARNING: redirect to 10.0.0.1/setup returned 302");
    ok(prose?.parserUsed === "nagios" && !prose.destinationIp,
      "nagios: only the literal \"<ip> port <n>\" form becomes an endpoint — an address inside a URL in plugin prose is not a refused connection");
  }

  {
    // NormalizedLog has no `process` column, so a Carbon Black watchlist hit's
    // binary and command line have to reach the queryable fields bag or they
    // are only findable by substring-matching the message.
    const cb: any = (parseLogLine as any)(JSON.stringify({ docs: [{
      process_name: "rundll32.exe", cmdline: "rundll32.exe shell32.dll,ShellExec_RunDLL",
      hostname: "DEV-BUILD-03", username: "svc_build", watchlist_name: "Suspicious LOLBins",
    }] }));
    ok(cb?.parserUsed === "carbonblack" && String(JSON.stringify(cb?.fields ?? {})).includes("ShellExec_RunDLL"),
      "carbonblack: the watchlist hit's command line reaches fields.commandLine — there is no `process` column to put it in, so a hunt would otherwise have to substring-match the message");

    // Censys and nmap both report MANY ports. Neither elects one.
    const cen: any = (parseLogLine as any)(pick("censys") ?? "{}");
    ok(cen?.parserUsed === "censys" && cen.port === undefined
       && String(JSON.stringify(cen?.fields ?? {})).includes("3306"),
      "censys: a host exposing 22, 443 and 3306 leaves NormalizedLog.port empty — electing one would assert something untrue about the other two — and the exposed surface, which was computed for the message and set as no field, is queryable as fields.openPorts");

    // AWS Security Lake reads the OCSF principal, which the corpus line lacks.
    const lake: any = (parseLogLine as any)(JSON.stringify({
      activity_name: "Create", class_name: "Account Change", severity: "High", severity_id: 4,
      cloud: { account: { uid: "123456789012" }, region: "us-east-1" },
      metadata: { product: { name: "CloudTrail" } },
      actor: { user: { name: "mallory", uid: "AIDA1" } },
      src_endpoint: { ip: "203.0.113.55" }, time: 1752998400000,
    }));
    ok(lake?.user === "mallory" && lake?.action === "Create",
      "aws-security-lake: OCSF names the principal `actor.user.name`; only `actor.user.uid` was consulted, and only as an IP fallback, so \"who created this account\" could not be asked of a feed that exists to answer it");
  }

  {
    // The point of deriving the action from the EventID: three shippers, one
    // event, one answer.
    const winLine = pick("elastic-agent-winlog") ?? "{}";
    const withShipper: any = (parseLogLine as any)(winLine);
    const noShipper: any = (parseLogLine as any)(
      JSON.stringify({ EventID: 4625, Computer: "fin-dc-01.corp.example",
        TargetUserName: "amcguire", TargetDomainName: "CORP", IpAddress: "10.44.2.117",
        LogonType: "3", Status: "0xc000006d" }));
    ok(withShipper?.action && noShipper?.action && withShipper.action === noShipper.action,
      "the same 4625 gets the same action whether or not the shipper normalised it — winlogbeat sends \"logon-failed\", NXLog sends nothing, and passing each through would have made a failure rule match only the shipper it was written against");

    // Suricata: an ALERT that also carries an http sub-object.
    // This case is why `tests/repo-integrity.test.ts` now refuses duplicate
    // corpus labels: main added a SECOND fixture named `suricata-eve-alert` (a
    // log4j alert with no http sub-object at all), and the bare lookup silently
    // switched to it — failing an assertion about a record that had not
    // changed. The duplicates have since been given distinct names; `contains`
    // is kept as a second line of defence, because the guard only enforces one
    // label per FILE and several lines may still share a label within one.
    const sur: any = (parseLogLine as any)(pick("suricata-eve-alert", "www.example.com") ?? "{}");
    ok(sur?.parserUsed === "suricata" && String(JSON.stringify(sur?.fields ?? {})).includes("www.example.com"),
      "suricata: on an alert `application` is the signature identity, so the observed Host header was dropped — \"which internal host talked to which external name\" is the question a network feed exists to answer");
    // The log4j fixture carries no http/dns/tls object, so it legitimately has
    // no observed host — asserted separately rather than conflated with the
    // case above, and now addressed by its own label rather than by a substring.
    const surNoHttp: any = (parseLogLine as any)(pick("suricata-eve-alert-log4j-blocked") ?? "{}");
    ok(surNoHttp?.parserUsed === "suricata"
       && !String(JSON.stringify(surNoHttp?.fields ?? {})).includes("observedHost"),
      "…and an alert carrying no http/dns/tls sub-object gets NO observedHost — the field appears when the record observed a host, not because the parser felt it should");
    ok(sur && sur.hostname === undefined,
      "…and it is deliberately NOT written to `hostname`: that column means the device that REPORTED the event, and filing a requested website there would poison asset correlation for every rule that joins on it");

    // Hillstone declines a placeholder principal and keeps a real one.
    const hsPlaceholder: any = (parseLogLine as any)(pick("hillstone-sga-traffic-deny") ?? "");
    ok(hsPlaceholder?.parserUsed === "hillstone" && !hsPlaceholder.user,
      "hillstone: `user=\"unknown\"` is a placeholder and is correctly declined — the ledger reports it as a dropped user, and that report is a false positive left standing rather than papered over");
    const hsReal: any = (parseLogLine as any)(
      (pick("hillstone-sga-traffic-deny") ?? "").replace('user="unknown"', 'user="jdoe"'));
    ok(hsReal?.user === "jdoe", "…and a real principal on the same line shape still comes through");
  }

  {
    // Aqua's runtime BLOCK: node, address and binary were all dropped at once.
    const aqua: any = (parseLogLine as any)(pick("aqua-runtime-block") ?? pick("parseAquaSecurityJson") ?? "{}");
    const aquaLine = [...allByLabel.values()].flat().find((l) => l.includes('"category":"runtime_policy"'));
    const a: any = aquaLine ? (parseLogLine as any)(aquaLine) : aqua;
    ok(a?.hostname === "aqua-node-04.acmecorp.com" && a?.sourceIp === "10.42.8.19"
       && String(JSON.stringify(a?.fields ?? {})).includes('"process":"nc"'),
      "parseAquaSecurityJson: a runtime-policy BLOCK named the node in `host_name`, its address in `host_ip` and the offending binary in `process_name`, and all three were dropped — so \"which node blocked netcat\" could not be asked of the one event class Aqua exists to produce");
    // `username: "N/A"` is a literal, not a name.
    const srx: any = (parseLogLine as any)(pick("parseJuniperSRXJson") ?? "{}");
    ok(srx && !srx.user,
      "…and Juniper's `username: \"N/A\"` is a placeholder, not an account — filing it would let a groupBy-user rule count unrelated flows as one principal");
  }

  // ── Chronicle: the repeated-field trap, one level deeper than documented ──
  console.log("\n=== Chronicle's principal is a UDM noun, and `ip` inside it is REPEATED ===");
  {
    const chronicle = JSON.stringify({
      type: "RULE_DETECTION",
      detectionTime: "2026-08-08T14:22:11.000Z",
      detection: [{ ruleName: "Suspicious Service Account Use", severity: "HIGH", alertState: "ALERTING" }],
      collectionElements: [{ label: "src", references: [{ event: { principal: {
        ip: ["10.4.0.21"], hostname: "FIN-WS-014", user: { userid: "svc_backup" },
      } } }] }],
    });
    const p: any = (parseLogLine as any)(chronicle);
    ok(p?.parserUsed === "google-chronicle", "the Chronicle detection still routes to google-chronicle");
    ok(p?.sourceIp === "10.4.0.21",
      "principal.ip is a REPEATED UDM field (`[\"10.4.0.21\"]`) — safeIp() received the array and returned undefined, so every Google SecOps detection arrived with no source IP. This is the same trap the function's own comment already documents for `detection`, one level deeper");
    ok(p?.hostname === "FIN-WS-014" && p?.user === "svc_backup",
      "hostname and user.userid sit beside it in the same principal noun and were never read at all");
    ok(p?.timestamp && new Date(p.timestamp).toISOString() === "2026-08-08T14:22:11.000Z",
      "Google's Detection resource field is `detectionTime`; `detectionTimestamp` is not a UDM field name, so every record silently fell back to Date.now() and carried the INGEST time instead of the detection time");

    // The scalar form must keep working — the fix widens, it does not replace.
    const scalar = JSON.parse(chronicle);
    scalar.collectionElements[0].references[0].event.principal.ip = "10.4.0.99";
    const q: any = (parseLogLine as any)(JSON.stringify(scalar));
    ok(q?.sourceIp === "10.4.0.99", "…and a scalar `ip` still parses — the array handling is additive");
  }

  // ── MISP composite attribute types ───────────────────────────────────────
  console.log("\n=== MISP's `ip-src|port` composite encodes two values in one string ===");
  {
    const p: any = (parseLogLine as any)(JSON.stringify({ Event: {
      id: "4522", info: "C2 infrastructure", threat_level_id: "1", date: "2026-07-20",
      Attribute: [{ type: "ip-src|port", value: "198.51.100.7|8443" }],
    } }));
    ok(p?.sourceIp === "198.51.100.7" && p?.port === 8443,
      "the value is \"ip|port\" — handing the whole string to safeIp() would reject it and lose the address too, so it is split first");
  }

  // ── Negative controls: fields deliberately left unset ────────────────────
  console.log("\n=== a value that would be WRONG is not invented to satisfy the ledger ===");
  {
    // The SentinelOne parser now reads a peer and port, but only from the keys
    // SentinelOne uses on its NETWORK event type. A threat export names no peer
    // at all, and must not acquire one — the fix is additive to firewallControl
    // records, not a new source of empty-but-present columns on every EDR alert.
    const s1Threat: any = (parseLogLine as any)(byLabel.get("sentinelone-threat-json") ?? "{}");
    ok(s1Threat?.parserUsed === "sentinelone" && s1Threat.sourceIp === "192.168.10.44",
      "a SentinelOne threat export still parses and still names its endpoint");
    ok(s1Threat && s1Threat.destinationIp === undefined && s1Threat.port === undefined,
      "…and gains NO destination or port: a malware detection has no network peer, and inventing one would put a null island on every EDR alert that a network-join rule would then match on");

    const gn: any = (parseLogLine as any)(byLabel.get("greynoise-context") ?? "{}");
    ok(gn && !gn.user,
      "GreyNoise's `actor` (\"Mirai\") names a THREAT ACTOR, not an account — feeding it to `user` would fabricate an identity that does not exist, so it is exposed as a field instead");
    ok(String(JSON.stringify(gn?.fields ?? {})).includes("Mirai"),
      "…and it is still reachable, under fields.threat_actor");

    const anomaliDomain: any = (parseLogLine as any)(JSON.stringify({
      itype: "mal_domain", value: "bad.example.com", confidence: 92, severity: "high",
      tlp: "amber", source: "Anomali Labs", modified_ts: "2026-07-21T09:00:00Z",
    }));
    ok(anomaliDomain?.parserUsed === "anomali-json" && !anomaliDomain.sourceIp,
      "an Anomali itype of `mal_domain` carries a hostname, not an address — only the *_ip family is promoted to sourceIp");

    const extreme: any = (parseLogLine as any)(JSON.stringify({ exos_version: "3.2.1", port: 443, vlan_name: "core" }));
    ok(extreme?.parserUsed === "parseExtremeNetworksJson" && extreme.port === undefined,
      "an EXOS `port` is a SWITCH INTERFACE, not a transport port — filing it in NormalizedLog.port would silently match interface 443 against HTTPS rules");
    ok(String(JSON.stringify(extreme?.fields ?? {})).includes("443"),
      "…it is exposed as fields.switch_interface, where a query can ask for it by its real meaning");

    const actimize: any = (parseLogLine as any)(JSON.stringify({
      account: "ACT-9001", actimize_version: "9.3.0", alert_type: "AML_suspicious", amount: 50000,
    }));
    ok(actimize?.parserUsed === "actimize-json" && !actimize.user,
      "Actimize's `account` is a BANK ACCOUNT NUMBER — unlike ARCON's privileged account it is not a principal, and filing it under `user` would make user-keyed rules count account numbers as identities");

    const arcon: any = (parseLogLine as any)(JSON.stringify({ account: "admin@dbserver02", arcon_version: "5.2.0" }));
    ok(arcon?.parserUsed === "arcon-pam-json" && arcon.user === "admin@dbserver02",
      "…whereas ARCON's `account` IS the privileged principal, and is often the only one a vault-mediated session names");

    // A PowerShell script block that references a dotted quad OUTSIDE a URL
    // must not manufacture a network indicator.
    const psNoUrl: any = (parseLogLine as any)(JSON.stringify({
      EventID: 4104, Hostname: "WKS-1", AccountName: "jdoe",
      ScriptBlockText: "$mask = '255.255.255.0'; Set-NetIPAddress -PrefixLength 24",
    }));
    ok(psNoUrl?.parserUsed === "parseWindowsPowerShellJson" && !psNoUrl.destinationIp,
      "a subnet mask in a script block is not a callback — only an http(s):// IP literal becomes destinationIp");
  }

  console.log(`\nparser-field-keying: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Every confirmed field-dropper now reaches a column a rule can key on.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
