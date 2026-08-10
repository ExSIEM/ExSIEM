/**
 * The CENTRAL detection-field extractor runs a regex over the RAW record.
 *
 * `_extractDetectionFields` gives every one of ~3,800 parsers a uniform
 * `fields` bag — processName, commandLine, filePath, userAgent, httpMethod,
 * requestUrl, eventId — without each vendor parser having to plumb them
 * through. That leverage cuts both ways: a defect there is a defect on every
 * source at once, and it will not show up as a parse failure or a missing
 * field. It shows up as a field that is present, plausible, and WRONG.
 *
 * Two such defects are pinned here, both found by feeding real vendor payloads
 * through `parseLogLine` and comparing the extracted value to the value that
 * was actually in the object:
 *
 *   • STRUCTURED VALUES. Callers pass permissive value patterns (userAgent
 *     uses `[^"]{1,300}`). When a vendor nests the key as an OBJECT the
 *     capture began at the brace and stopped at the next quote, so
 *     `fields.userAgent` was the single character `{`. Okta
 *     (`client.userAgent: {rawUserAgent, os, browser}`) and Azure AD sign-in
 *     logs both do this — two of the highest-volume identity sources any SIEM
 *     ingests. A field that is the same wrong character on every record is
 *     worse than an absent one: it groups the entire source together.
 *
 *   • JSON ESCAPING. The regex reads raw text, so a value out of a JSON
 *     document still carries JSON's escaping — the text holds `C:\\Users` for
 *     the value `C:\Users`. Nothing undid it, so EVERY Windows path extracted
 *     from JSON was doubled, including `fields.processName` on a 4688 Process
 *     Create. A rule written against the real path matched none of them.
 *
 * The negative cases matter as much: a plain KV syslog line must keep its lone
 * backslashes (there the backslash is literal, not an escape), and a key whose
 * value is genuinely absent must stay absent rather than acquire a placeholder.
 *
 * Run:  npx tsx tests/detection-field-extraction.test.ts
 *
 * Stump Industries, LLC
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");
  const parse = (o: unknown) => (parseLogLine as any)(typeof o === "string" ? o : JSON.stringify(o));

  console.log("\n=== a nested OBJECT never becomes the value of a scalar field ===");
  {
    // Okta System Log, as Okta actually emits it.
    const okta = {
      eventType: "user.session.start", severity: "WARN",
      outcome: { result: "SUCCESS" },
      actor: { id: "00u1a2b3", type: "User", alternateId: "jdoe@corp.example" },
      client: {
        ipAddress: "203.0.113.9",
        userAgent: { rawUserAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/128", os: "Windows 10", browser: "CHROME" },
        geographicalContext: { country: "Russia", countryCode: "RU" },
      },
    };
    const p: any = parse(okta);
    ok(p, "the Okta System Log record still parses");
    ok(p?.fields?.userAgent !== "{",
      "fields.userAgent is not the literal \"{\" — the capture used to begin at the brace of the nested object and stop at the next quote, so every Okta record carried the same wrong character");
    ok(p?.fields?.userAgent === okta.client.userAgent.rawUserAgent,
      "…and it is the real agent string: `rawUserAgent` is Okta's own name for the scalar inside that object, so the value is recovered rather than merely declined");

    // Azure AD sign-in logs nest it too, under a key the extractor does not
    // know. Declining is the correct outcome — inventing would not be.
    const azure = {
      category: "SignInLogs",
      properties: {
        userPrincipalName: "jdoe@corp.example", ipAddress: "203.0.113.9",
        userAgent: { raw: "Mozilla/5.0" }, status: { errorCode: 0 },
      },
    };
    const a: any = parse(azure);
    ok(a, "the Azure AD sign-in record still parses");
    ok(a?.fields?.userAgent === undefined,
      "…and when the nested scalar is under a key the extractor does not know, the field is ABSENT rather than \"{\" — an empty field is honest, a wrong one is not");
  }

  console.log("\n=== a Windows path out of JSON is the path, not its JSON escaping ===");
  {
    const s1Path = "C:\\Users\\jdoe\\Downloads\\invoice_scan.exe";
    const s1: any = parse({
      threatInfo: {
        threatName: "invoice_scan.exe", classification: "Malware",
        filePath: s1Path, mitigationStatus: "mitigated", confidenceLevel: "malicious",
      },
      agentRealtimeInfo: { agentComputerName: "FIN-WS-014", agentIpV4: "10.44.2.117" },
      agentDetectionInfo: { agentLastLoggedInUserName: "jdoe" },
    });
    ok(s1, "the SentinelOne threat record still parses");
    ok(s1?.fields?.filePath === s1Path,
      "fields.filePath equals the path that was actually in the object — it used to come back as C:\\\\Users\\\\jdoe\\\\… because the regex read the raw JSON text and nothing undid JSON's escaping");

    const winPath = "C:\\Windows\\System32\\cmd.exe";
    const win: any = parse({
      EventID: 4688, Computer: "WKS-1", SubjectUserName: "jdoe",
      NewProcessName: winPath, CommandLine: "cmd.exe /c whoami",
    });
    ok(win, "the 4688 Process Create record still parses");
    ok(win?.fields?.processName === winPath,
      "fields.processName on a 4688 is the real path — this is the most rule-carrying process telemetry there is, and every Sigma-style rule written against C:\\Windows\\System32\\… matched none of it");

    // A UNC path exercises the leading double backslash, which is the case a
    // naive "collapse all doubles" fix would get wrong in the other direction.
    const unc = "\\\\fs01\\Finance\\Payroll\\Q3.xlsx";
    const u: any = parse({ EventID: 4688, Computer: "WKS-1", SubjectUserName: "jdoe", NewProcessName: unc });
    ok(u?.fields?.processName === unc,
      "…and a UNC path keeps BOTH of its leading backslashes — \\\\\\\\fs01\\\\Finance is four characters of escaping for two real ones, and collapsing them blindly would corrupt every file-share path");
  }

  console.log("\n=== a plain KV syslog line keeps its literal backslashes ===");
  {
    // Outside a JSON document a lone backslash is NOT an escape, and this is
    // not a hypothetical: `C:\Temp\new\bad.exe` contains `\t` and `\n`, so
    // unescaping a KV line would rewrite the path as
    // `C:<TAB>emp<NEWLINE>ew\bad.exe`. Real Windows paths hit this constantly —
    // \Temp, \new, \bin, \rundll32 — which is why the unescape is gated on the
    // record actually being a JSON document.
    const p: any = parseLogLine(
      "Aug  8 14:22:31 wks1 sysmon: EventID=11 file_path=C:\\Temp\\new\\bad.exe user=CORP\\jdoe");
    ok(p?.fields?.filePath === "C:\\Temp\\new\\bad.exe",
      "a KV syslog path survives verbatim — \\Temp and \\new are literal backslashes here, and treating them as JSON escapes would silently rewrite the path to contain a tab and a newline");
    ok(!String(p?.fields?.filePath ?? "").includes("\t") && !String(p?.fields?.filePath ?? "").includes("\n"),
      "…and specifically contains no control characters where the path had directory separators");
  }

  console.log("\n=== a bare KV value stops at the next key, not at end of line ===");
  {
    // A bare value has no closing delimiter, so the permissive patterns callers
    // pass ran to end of line and welded the following fields into the value.
    const cef: any = parseLogLine(
      "<134>Aug  8 14:22:31 fw1 CEF:0|McAfee|ePO|5.10|1234|Malware Detected|8|"
      + "src=10.4.2.19 suser=jdoe filePath=C:\\Temp\\dropper.exe fname=dropper.exe act=blocked");
    ok(cef?.fields?.filePath === "C:\\Temp\\dropper.exe",
      "filePath on a CEF malware alert is the path alone — it used to come back as `C:\\Temp\\dropper.exe fname=dropper.exe act=blocked`, three fields welded into one, so a rule keyed on the path matched nothing");

    // Windows paths contain spaces, so the cut is at the next `key=` pair and
    // NOT at the first space — cutting there would truncate more than it fixed.
    const spaced: any = parseLogLine(
      "Aug  8 14:22:31 wks1 edr: alert=malware file_path=C:\\Program Files\\Acme\\svc.exe src_ip=10.0.0.5");
    ok(spaced?.fields?.filePath === "C:\\Program Files\\Acme\\svc.exe",
      "…and a path containing a space survives intact, because the boundary is the next key= pair rather than the first whitespace");

    // A QUOTED value keeps its delimiter and is not second-guessed.
    const quoted: any = parseLogLine(
      'Aug  8 14:22:31 wks1 edr: alert=malware file_path="C:\\Temp\\a b c.exe" src_ip=10.0.0.5');
    ok(quoted?.fields?.filePath === "C:\\Temp\\a b c.exe",
      "…and a quoted value is left exactly as the quotes delimit it");
  }

  console.log("\n=== the escape handling is JSON's, not a guess ===");
  {
    // A value carrying a quote, a tab and a unicode escape round-trips.
    const tricky = 'C:\\Temp\\a"b\tc\u00e9.exe';
    const p: any = parse({ EventID: 4688, Computer: "WKS-1", SubjectUserName: "jdoe", NewProcessName: tricky });
    // The capture stops at the first unescaped quote, so an embedded quote
    // truncates; what must NOT happen is a mangled prefix.
    const got = String(p?.fields?.processName ?? "");
    ok(got === "" || tricky.startsWith(got),
      `whatever survives is a genuine PREFIX of the real value, never a re-encoded version of it (got ${JSON.stringify(got)})`);
    ok(!got.includes("\\\\") && !got.includes("\\t"),
      "…and it carries no leftover JSON escaping");
  }

  console.log(`\ndetection-field-extraction: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("The shared extractor's fields hold the values the records actually carried.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
