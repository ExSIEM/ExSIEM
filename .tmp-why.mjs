process.env.EXSIEM_OFFLINE ||= "true";
const oob = await import("/home/user/ExSIEM-fixed/server/outOfBoxRules.ts");
const { isSafeRegexShape } = await import("/home/user/ExSIEM-fixed/server/customParserEngine.ts");
const cloud = await import("/home/user/ExSIEM-fixed/server/cloudDetectionRules.ts");
const { parseLogLine } = await import("/home/user/ExSIEM-fixed/server/logParsers.ts");
const lib = [...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape), ...cloud.ALL_CLOUD_RULES];
const cases = [
  ["printer-driver-install", "<134>Aug 22 12:03:00 srv-print01 PrintService-Admin: 316 Printer driver HP Universal PCL6 version 7.0.3 added successfully", ["PrintNightmare Exploitation"]],
  ["pentest-authorized-msf", "<134>Aug 22 12:33:00 grc01 servicenow: authorized pen-test engagement PT-2023 approved, metasploit permitted in scope", ["Metasploit Framework Activity Detected","Exploitation or Post-Exploitation Framework Executed"]],
  ["modbus-write-in-baseline", "<134>Aug 22 12:53:00 ics-ids01 nozomi: Modbus WRITE_SINGLE_COIL to PLC-3 from 10.4.1.3, source in baseline operator allow-list", ["ICS Protocol Command Injection","OT Protocol Anomaly Detected"]],
  ["zerologon-patch-applied", "<134>Aug 22 12:03:00 wsus01 patching: KB4565351 applied to dc03, remediates CVE-2020-1472 Netlogon elevation of privilege", ["MS-NRPC Zerologon Exploitation","ZeroLogon (CVE-2020-1472) Exploitation","Zerologon Exploitation Attempt"]],
];
for (const [id, line, names] of cases) {
  const p = parseLogLine(line);
  console.log(`\n=== ${id}`);
  console.log(`  parsed.message: ${String(p.message).slice(0,120)}`);
  for (const n of names) {
    const r = lib.find(x=>x.name===n);
    if (!r) { console.log(`  !! ${n} not in library`); continue; }
    for (const c of r.conditions ?? []) {
      const body = String(c.value).replace(/^\(\?i\)/, "");
      // Try each top-level alternative separately to name the offending branch.
      let hit = null;
      const inner = body.replace(/^\((.*)\)$/s, "$1");
      let depth=0, cur="", alts=[];
      for (const ch of inner) {
        if (ch==="(") depth++; if (ch===")") depth--;
        if (ch==="|" && depth===0) { alts.push(cur); cur=""; } else cur+=ch;
      }
      alts.push(cur);
      for (const a of alts) { try { if (new RegExp(a,"i").test(line) || new RegExp(a,"i").test(String(p.message))) { hit = a; break; } } catch {} }
      const m = new RegExp(body,"i").test(line);
      console.log(`  [${n}] ${c.operator} matches-raw=${m}  branch: ${hit ? hit.slice(0,90) : "(none isolated)"}`);
    }
  }
}
process.exit(0);
