/** ExSIEM — release regression test. */
/**
 * A rule that looks for a number reads the field that holds it — not any
 * digit that happens to follow a keyword.
 *
 * Found on a 90-day replay: the first ordinary Windows network logon raised a
 * HIGH "Unusual Windows Logon Type" alert and opened an offense. The rule was
 * written as `4624 … LogonType … 8` with "up to 100 characters" between the
 * parts, and a 4624 record carries a source port after its logon type — so
 * `LogonType=3 … IpPort=49218` matched on the 8 in the port. Two more shipped
 * rules had the same shape: MongoDB's `result … 18` (any 18 after the word
 * "result": a minute, a day of the month) and the PowerShell downgrade rule's
 * `-version … 2` (`-Version 5.1 -File report2.ps1`).
 *
 *   npx tsx tests/a-rule-reads-the-value-not-a-nearby-digit.test.ts
 */
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

const { OUT_OF_BOX_RULES } = await import("../server/outOfBoxRules") as any;
/** The rule's message pattern as JavaScript, the way the engine compiles a leading (?i). */
function patternOf(name: string): RegExp {
  const rule = (OUT_OF_BOX_RULES as any[]).find((r) => r.name === name);
  if (!rule) throw new Error(`shipped rule not found: ${name}`);
  const cond = (rule.conditions as any[]).find((c) => c.field === "message" && c.operator === "regex");
  const raw = String(cond.value);
  return raw.startsWith("(?i)") ? new RegExp(raw.slice(4), "i") : new RegExp(raw);
}

console.log("\n1. Windows 4624: the logon TYPE is 8 or 11");
{
  const re = patternOf("Windows EventID 4624 Unusual Logon Type");
  const benign = [
    "Security EventID 4624 (Microsoft-Windows-Security-Auditing) Information — TargetUserName=asmith TargetDomainName=CORP LogonType=3 IpAddress=10.4.8.18 IpPort=49218 LogonGuid=a8b1",
    "Security EventID 4624 (Microsoft-Windows-Security-Auditing) Information — TargetUserName=svc-backup LogonType=5 ProcessId=0x811",
    "[EventID 4624] Account logged on: CORP\\asmith (Logon Type: 3) from 10.1.1.8:51188",
    "EventID 4624 LogonType=10 IpAddress=10.8.8.8 IpPort=3389",
    "EventID 4624 Logon Type: 81",
  ];
  for (const b of benign) ok(!re.test(b), `an ordinary logon is not unusual  [${b.slice(0, 70)}…]`);
  const real = [
    "Security EventID 4624 (Microsoft-Windows-Security-Auditing) Information — TargetUserName=asmith LogonType=8 IpAddress=10.4.8.18 IpPort=49218",
    "EventID 4624 An account was successfully logged on. Logon Type:\t\t11",
    '{"EventID":4624,"LogonType":"8","TargetUserName":"asmith"}',
    "[EventID 4624] Account logged on: CORP\\asmith (Logon Type: 8) from 10.1.1.8",
  ];
  for (const r of real) ok(re.test(r), `clear-text and cached-interactive logons still match  [${r.slice(0, 70)}…]`);
}

console.log("\n2. MongoDB: the RESULT is 18");
{
  const re = patternOf("MongoDB Unauthorized Access");
  ok(!re.test('{"atype":"authenticate","ts":{"$date":"2026-11-18T09:18:00.118Z"},"param":{"user":"app","db":"admin"},"result":0}'), "a successful authenticate at 09:18 on the 18th is not a failure");
  ok(!re.test('{"atype":"authenticate","remote":{"ip":"10.0.0.18","port":51818},"result":0}'), "…nor one from an address or port with an 18 in it");
  ok(re.test('{"atype":"authenticate","param":{"user":"app","db":"admin"},"result":18}'), "result 18 is");
  ok(re.test('{ "atype" : "authenticate", "param" : { "user" : "x" }, "result" : 18 }'), "…with MongoDB's own spacing");
  ok(re.test("Authentication failed user=app db=admin mech=SCRAM-SHA-256"), "the log-line form still matches");
}

console.log("\n3. PowerShell downgrade: the VERSION is 2");
{
  const re = patternOf("Downgrade Attack - PowerShell Version 2");
  ok(!re.test("powershell.exe -Version 5.1 -File C:\\ops\\report2.ps1"), "-Version 5.1 running report2.ps1 is not a downgrade");
  ok(!re.test("powershell.exe -version 7 -Command Get-Date -Year 2026"), "…nor version 7 with a 2 later in the line");
  ok(!re.test("powershell -version 20"), "…nor a version that merely starts with 2");
  ok(re.test("powershell.exe -version 2 -nop -c iex(New-Object Net.WebClient)"), "-version 2 is");
  ok(re.test("powershell -Version 2.0 -Command whoami"), "…and 2.0");
  ok(re.test("HostApplication=powershell EngineVersion=2.0 RunspaceId=x"), "…and an engine that reports 2.0");
  ok(re.test("powershell -v 2 -ep bypass -c x"), "…and the short switch with a bypass");
}

console.log("\n4. no shipped rule matches a bare one- or two-digit number after a gap");
{
  // `[^\n]{0,N}8|` — a keyword, anything, then a digit that ends the alternative.
  const loose = /\[\^\\n\]\{0,\d+\}\d{1,2}(?:\||\)|$)/;
  const offenders: string[] = [];
  for (const rule of OUT_OF_BOX_RULES as any[]) {
    for (const c of (rule.conditions ?? []) as any[]) {
      if (c?.operator === "regex" && typeof c.value === "string" && loose.test(c.value)) offenders.push(rule.name);
    }
  }
  ok(offenders.length === 0, `every numeric alternative is anchored to its field  [${offenders.length ? offenders.slice(0, 5).join("; ") : `${(OUT_OF_BOX_RULES as any[]).length} rules read`}]`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-rule-reads-the-value-not-a-nearby-digit: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
