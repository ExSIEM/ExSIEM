/** ExSIEM — release regression test. */
/**
 * The simulated company behind ./generate_seclogs and the Log Simulator writes
 * each product's own log format, its background stays quiet, and its attack
 * campaigns fire the shipped rules and playbooks the README says they do.
 *
 * Until 2026-12-31 the generator's "estate" was UFW lines, OpenSSH, BIND and
 * simplified Windows text plus invented JSON: only ExSIEM's generic parsers
 * read it, one line in four fired any rule, and no campaign could reach the
 * vendor rules (MFA fatigue, Business Email Compromise, Kerberoasting, the AWS
 * rules) or the playbooks bound to them. It is now Palo Alto, FortiGate, Cisco
 * ASA, Check Point, Suricata, Zscaler, Umbrella, Cloudflare, CrowdStrike,
 * Defender, NXLog Windows and Sysmon, Okta, Entra ID, Duo, Microsoft 365,
 * Proofpoint, CloudTrail, GuardDuty, SQL Server, vCenter and Linux.
 *
 * Two product defects stood between those records and the rules, and both are
 * pinned here because the campaigns exercise them:
 *   - the PAN-OS parser dropped a TRAFFIC record's port, App-ID and byte
 *     counters from the message, so "Large Outbound Data Transfer" and "Tor
 *     Exit Node Communication" could not fire on a Palo Alto firewall;
 *   - "Service Account Interactive Login" looked for "Logon Type: 10", which
 *     the Windows logon parsers render as "logonType=remoteInteractive(RDP)".
 *
 * Every line goes through the real syslog path — the worker that parses it and
 * gateSyslogEntries, which builds the stored row (and drops what it drops) —
 * then through every shipped rule (threshold rules replayed over the stored
 * rows) and the engine's own playbook matcher. No database.
 *
 * @needs-seconds 600 — every shipped rule over ~6,500 lines; about 80 s alone, longer under a parallel run (tools/lib/test-time-limit.cjs).
 *
 *   npx tsx tests/generated-estate-speaks-each-vendors-format.test.ts
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.DATABASE_URL = "postgresql://none:none@127.0.0.1:1/none";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); }
};
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

const ev: any = await import("../tools/lib/seclog-events.mjs");
const syslogWorker = (await import("../server/syslogWorker")).default;
const { gateSyslogEntries } = await import("../server/syslogServer");
const { _resetDedupForTest } = await import("../server/logGate");
const { compileRuleBody, simulateFirings } = await import("../server/ruleEvaluator");
const { buildLowerCache, canonicalAlertCategory } = await import("../server/realtimePipeline");
const oob: any = await import("../server/outOfBoxRules");
const { isSafeRegexShape } = await import("../server/customParserEngine");
const { ALL_CLOUD_RULES } = await import("../server/cloudDetectionRules");
const { ALL_AI_SECURITY_RULES } = await import("../server/aiSecurityRules");
const { OUT_OF_BOX_PLAYBOOKS, CONTAINMENT_ACTIONS } = await import("../server/outOfBoxPlaybooks");
const { playbookTriggerMatches } = await import("../server/soarEngine");

// ── The rules and playbooks a tenant ships with ──────────────────────────────
const defs: any[] = [
  ...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape).filter((r: any) => r.isEnabled !== false),
  ...ALL_CLOUD_RULES.filter((r: any) => r.enabled !== false),
  ...ALL_AI_SECURITY_RULES.filter((r: any) => r.enabled !== false),
];
const TENANT = "estate-gate";
const rules = defs.map((d, i) => compileRuleBody({
  id: `r${i}`, name: d.name, tenantId: TENANT, conditions: d.conditions, ruleLogic: d.ruleLogic,
  timeWindowMinutes: d.timeWindowMinutes, outputSeverity: d.outputSeverity ?? d.severity,
  outputCategory: d.outputCategory ?? d.category, mitreTechniqueIds: d.mitreTechniqueIds,
}));
const defOf = new Map<string, any>();
for (const d of defs) if (!defOf.has(d.name)) defOf.set(d.name, d);
const alertPlaybooks = OUT_OF_BOX_PLAYBOOKS.filter((p: any) => p.triggerType === "alert_based");
const unattended = new Set(alertPlaybooks
  .filter((p: any) => !p.requiresApproval && !(p.steps ?? []).some((s: any) => CONTAINMENT_ACTIONS.has(s.actionType)))
  .map((p: any) => p.name));

/** Lines → the rows the syslog listener would store, as gateSyslogEntries builds them. */
async function stored(lines: string[], sender: string): Promise<any[]> {
  _resetDedupForTest();
  return gateSyslogEntries(syslogWorker({ lines, sourceIp: sender }) as any, TENANT);
}
/** The rules a set of stored rows fires: single-event rules per row, threshold rules replayed over all of them. */
function fired(rows: any[]): Set<string> {
  const out = new Set<string>();
  const pending = new Map<string, { rule: any; rows: any[] }>();
  for (const row of rows) {
    const lc = buildLowerCache(row);
    for (const r of rules) {
      if (!r.match!(row, lc)) continue;
      if (r.threshold <= 1) out.add(r.name);
      else (pending.get(r.name) ?? pending.set(r.name, { rule: r, rows: [] }).get(r.name)!).rows.push(row);
    }
  }
  for (const [name, { rule, rows: hits }] of pending) if (simulateFirings(rule, hits).length) out.add(name);
  return out;
}
/**
 * The playbooks the alerts those rules raise would trigger (soarContext →
 * playbookTriggerMatches). Objects, not names: two shipped playbooks share the
 * name "Insider Threat Investigation".
 */
function playbooksFor(ruleNames: Iterable<string>): Set<any> {
  const out = new Set<any>();
  for (const name of ruleNames) {
    const d = defOf.get(name) ?? {};
    const category = d.outputCategory ?? d.category ?? null;
    const alert = {
      severity: String(d.outputSeverity ?? d.severity ?? "medium").toLowerCase(), category,
      canonicalCategory: canonicalAlertCategory(category), title: `Correlation: ${name}`, ruleName: name, ruleAlertTitle: d.alertTitle ?? null,
    };
    for (const p of alertPlaybooks) if (playbookTriggerMatches(p.triggerConditions, alert)) out.add(p);
  }
  return out;
}

// Which parsers may claim a device's lines: its vendor's, never a generic one.
const WINDOWS = ["parseWindowsLogonJson", "parseWindowsKerberosJson", "parseSysmonJson", "nxlog-windows-event", "windows-security-audit-json", "windows-service-event"];
const LINUX = ["syslog3164_auth", "webaccess", "syslog3164"];
const PARSERS: Record<string, string[]> = {
  "pa-edge-01": ["paloalto", "globalprotect"], "fgt-branch-01": ["fortinet-fortigate"], "asa-dmz-01": ["cisco", "parseCiscoASASyslog"],
  "cp-core-01": ["checkpoint"], "suricata-01": ["suricata"], zscaler: ["zscaler"], umbrella: ["cisco-umbrella"], cloudflare: ["cloudflare"],
  crowdstrike: ["crowdstrike-falcon-json"], "defender-xdr": ["defender"], "db-01": ["mssql", ...WINDOWS],
  okta: ["okta"], "entra-id": ["azure-ad"], duo: ["duo"], m365: ["office365", "sharepoint-audit"], proofpoint: ["proofpoint-tap-syslog"],
  cloudtrail: ["cloudtrail"], guardduty: ["guardduty"], "vcenter-01": ["vmware"],
};
const parsersFor = (device: string) => PARSERS[device]
  ?? (/^(dc-0\d|file-01|wks-\d+)$/.test(device) ? WINDOWS : /^(web-0\d|app-01|jump-01)$/.test(device) ? LINUX : []);

try {
  console.log("\n── 1. the estate ──");
  {
    const names = ev.DEVICES.map((d: any) => d.name);
    const addrs = names.map((n: string) => ev.deviceAddress(n));
    ok(names.length === 34 && new Set(names).size === names.length, `34 devices, each named once (${names.length})`);
    ok(new Set(addrs).size === addrs.length && addrs.every((a: string) => /^127\.77\.0\.\d{1,3}$/.test(a)), "each sends from its own address in 127.77.0.0/24");
    ok(ev.DEVICES.every((d: any) => d.kind && !/^(Firewall|Server|Workstation|Web server|Domain controller)$/.test(d.kind)),
      `each is a product, not a role (${ev.deviceSourceName("pa-edge-01")})`);
    ok(names.every((n: string) => parsersFor(n).length > 0), "every device has its vendor's parsers listed here");
    ok(ev.CAMPAIGNS.length === 11 && ev.CAMPAIGNS.every(([k]: [string]) => ev.CAMPAIGN_INFO[k]?.label && ev.CAMPAIGN_INFO[k]?.description),
      `11 campaigns, each with a label and description (${ev.CAMPAIGNS.map(([k]: [string]) => k).join(", ")})`);
    ok(ev.FAMILY_KEYS.includes("dns") && ev.FAMILIES.every((f: any) => f.label && f.description && f.weight > 0), `log types: ${ev.FAMILY_KEYS.join(", ")}`);
  }

  console.log("\n── 2. every line is its product's format, read by its vendor's parser ──");
  {
    const wrong: string[] = []; const generic: string[] = []; const misfiled: string[] = [];
    const seen = new Map<string, number>(); let total = 0;
    for (const seed of [1, 2, 3]) {
      ev.seedRng(seed); ev.buildIocPool(24);
      const lines: string[] = [];
      for (let i = 0; i < 600; i++) lines.push(ev.backgroundEvent(i % 10 === 0));
      for (const [, fn] of ev.CAMPAIGNS) lines.push(...fn());
      const rows = await stored(lines, "127.77.0.10");
      // The gate drops exact repeats; match rows to their lines by raw text.
      const rowOf = new Map<string, any>(rows.map((r) => [r.rawPayload.raw, r]));
      for (const line of lines) {
        total++;
        const device = ev.deviceOf(line);
        if (!device || !ev.deviceAddress(device)) { wrong.push(`no device: ${line.slice(0, 90)}`); continue; }
        seen.set(device, (seen.get(device) ?? 0) + 1);
        const row = rowOf.get(line);
        if (!row) continue;
        if (row.source !== device) misfiled.push(`${device} stored as source "${row.source}"`);
        const parser = row.rawPayload.parserUsed;
        if (!parsersFor(device).includes(parser)) generic.push(`${device}: ${parser} — ${line.slice(0, 110)}`);
      }
    }
    ok(wrong.length === 0, `every line names a device in its syslog header${wrong.length ? `: ${wrong[0]}` : ""}`);
    ok(misfiled.length === 0, `every stored row's source is the device that wrote it${misfiled.length ? `: ${misfiled[0]}` : ""}`);
    ok(generic.length === 0, `all ${total} lines are claimed by their vendor's parser${generic.length ? ` — ${generic.length} not: ${generic.slice(0, 3).join(" | ")}` : ""}`);
    const silent = ev.DEVICES.map((d: any) => d.name).filter((n: string) => !seen.get(n));
    ok(silent.length === 0, `every device writes lines (${seen.size} of ${ev.DEVICES.length})${silent.length ? `; silent: ${silent.join(", ")}` : ""}`);
  }

  console.log("\n── 3. the background is quiet ──");
  {
    // Ten minutes at 20 events a second, timestamped as the generator spaces
    // them, with no indicators mixed in. A background that raises alerts on its
    // own buries the campaigns and runs the playbooks on noise.
    ev.seedRng(42); ev.buildIocPool(24);
    const t0 = Date.now() - 600_000;
    const lines: string[] = [];
    for (let i = 0; i < 12_000; i++) { const at = new Date(t0 + i * 50); ev.setClock(() => at); lines.push(ev.backgroundEvent(false)); }
    ev.setClock(null);
    const rows = await stored(lines, "127.77.0.10");
    const hits = fired(rows);
    ok(rows.length >= 11_000, `the gate stores the background (${rows.length} of ${lines.length})`);
    ok(hits.size === 0, `ten minutes of background fire no rule${hits.size ? `: ${[...hits].slice(0, 6).join(", ")}` : ""}`);
  }

  console.log("\n── 4. each campaign fires the rules and playbooks the README names ──");
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  const table = readme.split("| Campaign | Shape | For example, fires |")[1]?.split("\n\n")[0] ?? "";
  const claims = table.split("\n").filter((l) => /^\| [A-Z]/.test(l)).map((l) => {
    const cells = l.split("|").slice(1, -1).map((c) => c.trim());
    const [rulesCell, pbCell] = cells[2].split(" → ");
    return { label: cells[0], rules: rulesCell.split(", "), playbooks: (pbCell ?? "").split(", ").filter(Boolean) };
  });
  const keyOf = new Map<string, string>(Object.entries(ev.CAMPAIGN_INFO).map(([k, v]: [string, any]) => [v.label, k]));
  ok(claims.length === ev.CAMPAIGNS.length && claims.every((c) => keyOf.has(c.label)),
    `the README's campaign table has a row for each of the ${ev.CAMPAIGNS.length} campaigns (${claims.length} rows)`);
  const reached = new Set<any>();
  for (const seed of [1, 2, 3]) {
    ev.seedRng(seed); ev.buildIocPool(24);
    const misses: string[] = [];
    for (const [key, fn] of ev.CAMPAIGNS) {
      const hits = fired(await stored(fn(), "127.77.0.10"));
      const found = playbooksFor(hits);
      for (const p of found) reached.add(p);
      const pbs = new Set([...found].map((p) => p.name));
      const claim = claims.find((c) => keyOf.get(c.label) === key);
      if (!claim) continue;
      for (const r of claim.rules) if (![...hits].some((h) => h.startsWith(r))) misses.push(`${key}: rule "${r}"`);
      for (const p of claim.playbooks) if (!pbs.has(p)) misses.push(`${key}: playbook "${p}"`);
    }
    ok(misses.length === 0, `seed ${seed}: every campaign fires the rules and playbooks its README row names${misses.length ? ` — missing ${misses.join("; ")}` : ""}`);
  }
  const claimed = /Together the campaigns reach (\d+) of the (\d+) alert-triggered built-in playbooks/.exec(readme);
  ok(!!claimed && Number(claimed[2]) === alertPlaybooks.length && Number(claimed[1]) === reached.size,
    `the README's "${claimed?.[0] ?? "reach N of M"}" is what they reach: ${reached.size} of ${alertPlaybooks.length} (not reached: ${alertPlaybooks.filter((p: any) => !reached.has(p)).map((p: any) => p.name).join(", ")})`);
  ok(readme.includes(`eleven **attack campaigns**`) && readme.includes(`each of its ${ev.DEVICES.length} simulated devices`),
    "the README gives the campaign and device counts");
  const reachedNames = new Set([...reached].map((p) => p.name));
  ok(unattended.size === 6 && [...unattended].every((p) => reachedNames.has(p)),
    `the ${unattended.size} unattended playbooks are all reached (${[...unattended].join(", ")})`);
  ok([...unattended].every((p) => readme.replace(/\n/g, " ").includes(p)), "…and the README names each of them");

  console.log("\n── 5. the two defects the campaigns ran into stay fixed ──");
  {
    const one = async (line: string) => (await stored([line], "127.77.0.10"))[0];
    const pan = await one(`<14>Dec 31 10:00:00 pa-edge-01 1,2026/12/31 10:00:00,013201004567,TRAFFIC,end,2561,2026/12/31 10:00:00,10.10.1.50,198.51.100.9,198.51.100.2,198.51.100.9,allow-outbound-web,corp\\jsmith,,ssl,vsys1,trust,untrust,ethernet1/2,ethernet1/1,Log-Forward-SIEM,2026/12/31 10:00:00,123456,1,51515,443,40000,443,0x400019,tcp,allow,6123456789,6123000000,456789,9000,2026/12/31 10:00:00,600,online-storage-and-backup,0,7340000001,0x8000000000000000,10.0.0.0-10.255.255.255,United States,0,4500,4500,tcp-fin,0,0,0,0,,pa-edge-01,from-policy,,,0,,0,,N/A,0,0,0,0`);
    ok(/dport=443/.test(pan?.message) && /app=ssl/.test(pan?.message) && /bytes_sent=6123000000/.test(pan?.message),
      `a PAN-OS TRAFFIC record's message carries its port, App-ID and bytes (${pan?.message})`);
    ok(fired([pan]).has("Large Outbound Data Transfer"), "…so a 6 GB upload through a Palo Alto fires Large Outbound Data Transfer");
    const rdp = await one(`<134>1 2026-12-31T10:00:00Z dc-01 nxlog - - - {"EventTime":"2026-12-31 10:00:00","Hostname":"dc-01.corp.example","Channel":"Security","EventID":4624,"SourceName":"Microsoft-Windows-Security-Auditing","LogonType":10,"TargetUserName":"svc_backup","TargetDomainName":"CORP","IpAddress":"10.10.1.9","LogonProcessName":"User32","AuthenticationPackageName":"Negotiate","WorkstationName":"JUMP-01","Message":"An account was successfully logged on."}`);
    ok(/logonType=remoteInteractive/.test(rdp?.message) && fired([rdp]).has("Service Account Interactive Login"),
      `an RDP logon by svc_backup, as the Windows parser renders it, fires Service Account Interactive Login (${rdp?.message})`);
    const net3 = await one(`<134>1 2026-12-31T10:00:00Z dc-01 nxlog - - - {"EventTime":"2026-12-31 10:00:00","Hostname":"dc-01.corp.example","Channel":"Security","EventID":4624,"SourceName":"Microsoft-Windows-Security-Auditing","LogonType":3,"TargetUserName":"svc_backup","TargetDomainName":"CORP","IpAddress":"10.10.1.9","LogonProcessName":"Kerberos","AuthenticationPackageName":"Kerberos","WorkstationName":"FILE-01","Message":"An account was successfully logged on."}`);
    ok(!fired([net3]).has("Service Account Interactive Login"), "…and its ordinary network logon does not");
  }
} catch (e: any) {
  failed++;
  console.log(`  ✗ FAIL: ${e?.stack ?? e}`);
}

console.log(`\n  Generated estate: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
