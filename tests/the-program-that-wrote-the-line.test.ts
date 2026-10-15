/** ExSIEM — release regression test. */
/**
 * Which program wrote this line, and what was its pid?
 *
 * `process.pid` was populated on 2 of the 1,277 non-synthetic corpus records
 * and `process.name` on 44 — while 96 of those records name both OUTRIGHT in
 * the syslog header, in the TAG field RFC 3164 §4.1.3 defines for exactly this:
 * `sshd[48221]`, `haproxy[1847]`, `radiusd[1122]`, `slapd[901]`, `named[8842]`,
 * `mysqld[4412]`, `filterlog[48221]`, `chronyd[812]`, `systemd[1]`. Across 48
 * distinct programs. The three syslog header patterns in server/parsers/common.ts
 * were already CONSUMING that slot to find the hostname — `\S+?(?:\[\d+\])?:` —
 * and throwing it away, so the fix names the groups rather than adding a fourth
 * copy of the timestamp shapes. Section 2 is the regression guard on that edit:
 * capture group 1 must still be the host.
 *
 * Measured through the real compiled matcher (compileRule + buildLowerCache,
 * which is what a saved rule runs), over the 1,277 non-synthetic records:
 *
 *     process.name exists             44 -> 131
 *     process.pid  exists              2 -> 89
 *     process.name equals "sshd"       1 -> 10
 *
 * FOUR REFUSALS, each of which cost records and each of which is pinned below
 * because each was found by looking at what the sweep actually produced:
 *
 *   3. THE TAG SHAPE. RFC 3164 caps the TAG at 32 alphanumerics. Section 3
 *      pins five lines the slot catches that are not program names — Cisco's
 *      `%ASA-6-716002` and `%LINEPROTO-5-UPDOWN`, NetApp's
 *      `[fas8300-01:wafl.snap.delete:notice]`, the Windows provider
 *      `Microsoft-Windows-Windows-Defender[1116]`, and `krb5kdc[812](info)`.
 *      Sabotaging the shape check turns only ONE of those red, and the gate
 *      says so rather than implying otherwise: the other four are excluded by
 *      the bracketed-PID requirement, which none of them parses as. The shape
 *      is the spec's own bound and the thing that keeps a long message
 *      fragment out of the column.
 *
 *   4. A `/` IN THE TAG. `postfix/smtpd`, `postfix/smtp` and Barracuda's
 *      `inbound/pass` are what those products call those programs — but the
 *      normalizer's splitProcessPath, which exists for
 *      `C:\\Windows\\System32\\cmd.exe`, reads any `/` as a path separator and
 *      keeps the basename, so the first attempt stored `process.name = "pass"`.
 *      `pass` is not the name of a program. 7 records give up the column
 *      rather than hold a mangled value.
 *
 *   5. THE PAIR IS ATOMIC. The header names the program that WROTE the line; a
 *      parser that already named a process named a different one — the process
 *      the event is ABOUT. `sec-gw harfanglab[1123]: … rule_name=Suspicious_
 *      LSASS_Access …` has the parser setting process.name to `procdump.exe`,
 *      the binary the EDR caught, while 1123 is the agent's pid. The first
 *      attempt filled that pid alone, putting a name and a pid from two
 *      different processes in one record — worse than the empty column, since
 *      process.pid is what an analyst pivots on to find the rest of a
 *      process's activity.
 *
 *   6. THE BARE-TAG FORM. The same slot matches `tag:` with no pid on 131
 *      further records, and there the tag is usually NOT a program: `RT_FLOW`
 *      is a Juniper event class, and `EPOEvents`, `CyberArk`, `ESET`,
 *      `CheckPoint`, `PulseSecure`, `Brocade`, `AOS-CX`, `WatchGuard`,
 *      `AWSMacie`, `AWSInspector` and `ProofpointTAP` are the VENDOR. A
 *      bracketed numeric pid is the discriminator, and every one of the 48 it
 *      admits is a daemon. The price is recorded rather than hidden: `kernel`
 *      x15, `charon` x5 and `sudo` x2 are genuine programs given up for it.
 *
 * AND THERE IS NO `tag === result.source` GUARD, which the first attempt had,
 * copied from the hostname backfill beside it. It was wrong and cost 38 of the
 * 96: `source == hostname` is forbidden by invariant 3dt because a machine must
 * not be named after the vendor, but a program SHARING the product's name is
 * the ordinary case — haproxy logs are written by haproxy, and so are consul's,
 * redis's, exim's, sendmail's, dnsmasq's and snmpd's. Section 9 pins those.
 *
 * Usage: npx tsx tests/the-program-that-wrote-the-line.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");
const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");
const { backfillProcessFromHeader } = await import("../server/parsers/postParseBackfills");
const { _SYSLOG_HOST_BSD, _SYSLOG_HOST_5424, _SYSLOG_HOST_ISO } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nthe program that wrote the line\n");

/** The backfill alone, on a result a parser left empty. */
const backfill = (line: string, seed: Record<string, unknown> = {}): Record<string, any> => {
  const result: any = { source: "vendor", fields: { ...seed } };
  backfillProcessFromHeader(result, line);
  return result.fields ?? {};
};

type Rec = { file: string; line: string; p: any; np: any; entry: any };
const records: Rec[] = [];
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
    if (f === "coverage_synth_gates.json") continue;
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      let np: any;
      try { np = normalizeParsedLine(p, undefined, line); } catch { np = undefined; }
      records.push({
        file: f, line, p, np,
        entry: {
          id: String(records.length), tenantId: "t", normalizedPayload: np, action: p.action,
          user: p.user, sourceIp: p.sourceIp, destinationIp: p.destinationIp, hostname: p.hostname,
          port: p.port, protocol: p.protocol, category: p.category, message: p.message, rawLine: line,
        },
      });
    }
  }
}
ok(records.length > 1200, `0: the non-synthetic corpus parsed (${records.length} records)`);
const find = (needle: string): Rec | undefined => records.find((r) => r.line.includes(needle));

// ── 1. The tag and pid are read from all three header shapes ──────────────
{
  const bsd = backfill("Aug  8 14:22:31 pay-worker-14 sshd[48221]: Failed password for root");
  ok(bsd.processName === "sshd" && bsd.pid === 48221, `1: BSD header (${JSON.stringify(bsd)})`);
  const iso = backfill("2026-07-02T14:22:31.481920+00:00 mx1 pfilter[24990]: rprt s=xyz");
  ok(iso.processName === "pfilter" && iso.pid === 24990, `1: ISO header (${JSON.stringify(iso)})`);
  // RFC 5424 states APP-NAME and PROCID as separate fields, not `tag[pid]`.
  const rfc = backfill("<165>1 2026-08-08T14:22:31.847Z fw-edge-01 exsiem-agent 1847 ID47 [x@1 a=\"b\"] hi");
  ok(rfc.processName === "exsiem-agent" && rfc.pid === 1847, `1: RFC 5424 APP-NAME/PROCID (${JSON.stringify(rfc)})`);
  // A nil PROCID is RFC 5424's "-", and a nil APP-NAME likewise.
  ok(backfill("<165>1 2026-08-08T14:22:31.847Z fw-edge-01 exsiem-agent - ID47 [x@1 a=\"b\"] hi").pid === undefined,
    "1: a nil PROCID stores no pid");
  // The severity word several devices put between host and tag.
  const sev = backfill("Jul  2 14:35:00 bigip-ltm01 notice mcpd[5544]: 01070638:5: Pool member");
  ok(sev.processName === "mcpd" && sev.pid === 5544, `1: host, severity word, then tag (${JSON.stringify(sev)})`);
}

// ── 2. Group 1 of each header pattern is STILL the host ───────────────────
// The named groups were added to regexes whose first capture the hostname
// backfill reads positionally. If that shifted, hosts break silently.
{
  const bsd = _SYSLOG_HOST_BSD.exec("Aug  8 14:22:31 pay-worker-14 sshd[48221]: Failed password");
  ok(bsd?.[1] === "pay-worker-14", `2: BSD group 1 is the host (${bsd?.[1]})`);
  ok(bsd?.groups?.tag === "sshd" && bsd?.groups?.pid === "48221", "2: BSD names tag and pid");
  const iso = _SYSLOG_HOST_ISO.exec("2026-07-02T14:22:31.481920+00:00 mx1 pfilter[24990]: rprt");
  ok(iso?.[1] === "mx1", `2: ISO group 1 is the host (${iso?.[1]})`);
  ok(iso?.groups?.tag === "pfilter" && iso?.groups?.pid === "24990", "2: ISO names tag and pid");
  const r5 = _SYSLOG_HOST_5424.exec("<165>1 2026-08-08T14:22:31.847Z fw-edge-01 exsiem-agent 1847 ID47 x");
  ok(r5?.[1] === "fw-edge-01", `2: 5424 group 1 is the host (${r5?.[1]})`);
  ok(r5?.groups?.tag === "exsiem-agent" && r5?.groups?.pid === "1847", "2: 5424 names APP-NAME and PROCID");
  // The tag-only protection the host patterns exist for is unchanged.
  ok(_SYSLOG_HOST_BSD.exec("Aug  8 14:22:31 dhcpd DHCPACK on 10.0.0.5") === null,
    "2: a tag-only line still yields no host");
}

// ── 3. The tag shape refuses what is not a program name ───────────────────
{
  const cases: Array<[string, string]> = [
    ["Jul  2 14:10:01 asa-fw01 %ASA-6-716002: Group <SSL-VPN-Users> User <jsmith>", "a Cisco mnemonic"],
    ["Jul  2 14:20:02 rtr-core01 %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/1", "another Cisco mnemonic"],
    ["Aug 11 14:22:31 fas8300-01 [fas8300-01:wafl.snap.delete:notice]: Snapshot copy", "a NetApp bracket construct"],
    ["Aug  9 14:22:31 FIN-WS-2214 Microsoft-Windows-Windows-Defender[1116]: Windows Defender", "a 34-character Windows provider"],
    ["Aug 08 14:22:31 kdc-01 krb5kdc[812](info): AS_REQ (4 etypes) 10.44.2.117", "a tag with a severity suffix"],
  ];
  for (const [line, what] of cases) {
    const f = backfill(line);
    ok(f.processName === undefined && f.pid === undefined, `3: ${what} is not a process (${JSON.stringify(f)})`);
  }
  // …and the same, end to end, on the corpus records those lines come from.
  for (const [needle, what] of [["%ASA-6-716002", "the ASA record"],
                                ["Microsoft-Windows-Windows-Defender[1116]", "the Defender provider record"],
                                ["krb5kdc[812]", "the krb5kdc record"]] as const) {
    const r = find(needle);
    ok(!!r, `3: ${what} is in the corpus`);
    ok(r?.np?.process?.name === undefined, `3: ${what} stores no process.name (${r?.np?.process?.name})`);
  }
}

// ── 4. A tag containing `/` is declined rather than split ─────────────────
{
  for (const [line, tag] of [["Aug  8 14:22:31 mail-relay-01 postfix/smtpd[48221]: NOQUEUE: reject", "postfix/smtpd"],
                             ["Jul  2 14:05:30 barracuda inbound/pass[9921]: 198.51.100.90 SCAN", "inbound/pass"]] as const) {
    const f = backfill(line);
    ok(f.processName === undefined && f.pid === undefined, `4: ${tag} is declined (${JSON.stringify(f)})`);
  }
  // End to end: the column is EMPTY, not holding the basename.
  for (const needle of ["postfix/smtpd[48221]", "inbound/pass[9921]"]) {
    const r = find(needle);
    ok(!!r, `4: the ${needle} record is in the corpus`);
    ok(r?.np?.process?.name === undefined,
      `4: ${needle} stores no process.name, and in particular not its basename (${r?.np?.process?.name})`);
  }
}

// ── 5. The name and the pid are written together or not at all ────────────
{
  const line = "Jul 22 10:00:01 sec-gw harfanglab[1123]: agent_id=A-9f2c1 rule_name=Suspicious_LSASS_Access";
  ok(backfill(line, { processName: "procdump.exe" }).pid === undefined,
    "5: a parser-named process blocks the header's pid");
  ok(backfill(line, { process: "procdump.exe" }).pid === undefined,
    "5: the `process` spelling blocks it too");
  ok(backfill(line, { pid: 42 }).processName === undefined,
    "5: a parser-stated pid blocks the header's name");
  const seeded = backfill(line, { processName: "procdump.exe" });
  ok(seeded.processName === "procdump.exe", "5: and the parser's own answer is untouched");
  // The corpus record itself.
  const r = find("harfanglab[1123]");
  ok(!!r, "5: the HarfangLab record is in the corpus");
  ok(r?.np?.process?.name === "procdump.exe",
    `5: it keeps the binary the EDR caught (${r?.np?.process?.name})`);
  ok(r?.np?.process?.pid === undefined,
    `5: and does NOT take the agent's pid 1123 (${r?.np?.process?.pid})`);
}

// ── 6. The bare-tag form is not a process ─────────────────────────────────
{
  for (const [line, tag] of [["<134>2026 Aug 24 09:05:00 epo01 EPOEvents: ThreatName=\"EICAR test file\"", "EPOEvents"],
                             ["Aug 15 14:22:31 web-01 kernel: [12345.678901] out of memory", "kernel"],
                             ["Jul  2 14:38:20 ns-gw01 CheckPoint: action=\"accept\" src=10.0.0.1", "CheckPoint"]] as const) {
    const f = backfill(line);
    ok(f.processName === undefined && f.pid === undefined,
      `6: the bare tag ${tag} stores nothing (${JSON.stringify(f)})`);
  }
  // No vendor name reached the column anywhere in the corpus.
  const VENDORS = new Set(["rt_flow", "epoevents", "cyberark", "eset", "checkpoint", "pulsesecure",
    "brocade", "aos-cx", "watchguard", "awsmacie", "awsinspector", "proofpointtap", "sfims"]);
  const leaked = records.filter((r) => VENDORS.has(String(r.np?.process?.name ?? "").toLowerCase()));
  ok(leaked.length === 0,
    `6: no vendor tag became a process name (${leaked.map((r) => r.np?.process?.name).join(", ")})`);
}

// ── 7. The pid must be a pid ──────────────────────────────────────────────
{
  ok(backfill("Aug  8 14:22:31 host1 sshd[0]: nope").processName === undefined,
    "7: pid 0 is the scheduler, which does not write syslog");
  ok(backfill("Aug  8 14:22:31 host1 sshd[9999999]: nope").processName === undefined,
    "7: a pid past PID_MAX_LIMIT is refused");
  ok(backfill("Aug  8 14:22:31 host1 systemd[1]: Started Session 42").pid === 1,
    "7: pid 1 is init and is kept");
  ok(backfill("Aug  8 14:22:31 host1 hostd[9F3C1B70]: info").processName === undefined,
    "7: a hex thread id in the bracket is not a pid");
}

// ── 8. A SAVED RULE reaches it ────────────────────────────────────────────
{
  const hits = (field: string, operator: string, value: string): number => {
    const match = compileRule({ id: "r", tenantId: "t", name: "r", conditions: [{ field, operator, value }] } as any);
    return records.filter((r) => { try { return match(r.entry as any, buildLowerCache(r.entry as any)); } catch { return false; } }).length;
  };
  const name = hits("process.name", "exists", "");
  const pid = hits("process.pid", "exists", "");
  const sshd = hits("process.name", "equals", "sshd");
  ok(name >= 120, `8: a rule asking process.name exists reaches ${name} records (was 44, want >= 120)`);
  ok(pid >= 80, `8: a rule asking process.pid exists reaches ${pid} records (was 2, want >= 80)`);
  ok(sshd >= 8, `8: a rule asking process.name equals sshd reaches ${sshd} records (was 1, want >= 8)`);
}

// ── 9. The daemons that share their product's name still land ─────────────
// These are the 38 records the `tag === result.source` guard cost.
{
  for (const [needle, program, pid] of [
    ["haproxy[1847]", "haproxy", 1847],
    ["consul[1874]", "consul", 1874],
    ["redis[34521]", "redis", 34521],
    ["exim[9912]", "exim", 9912],
    ["dnsmasq[812]", "dnsmasq", 812],
    ["snmpd[912]", "snmpd", 912],
    ["sendmail[48213]", "sendmail", 48213],
    ["slapd[901]", "slapd", 901],
  ] as Array<[string, string, number]>) {
    const r = find(needle);
    ok(!!r, `9: the ${program} record is in the corpus`);
    ok(r?.np?.process?.name === program,
      `9: ${needle} stores process.name ${program} (${r?.np?.process?.name})`);
    ok(r?.np?.process?.pid === pid,
      `9: ${needle} stores process.pid ${pid} (${r?.np?.process?.pid})`);
  }
  // Every stored pair came from one program: no record holds a name from the
  // parser beside a pid from the header.
  const paired = records.filter((r) => r.np?.process?.pid !== undefined);
  ok(paired.length >= 80, `9: ${paired.length} records carry a pid`);
  const nameless = paired.filter((r) => r.np?.process?.name === undefined);
  ok(nameless.length === 0,
    `9: every record with a pid also names the process (${nameless.length} do not)`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the program that wrote the line");
