/**
 * The CEF lane spent its detection fields on prose, and filled `application`
 * with things that are not programs.
 *
 * ArcSight's extension dictionary names a field for each of these, and the
 * generic CEF parser appended two of them to the MESSAGE STRING —
 * `process=excel.exe file=setup.exe` — and read the rest not at all. Measured
 * over the twelve dictionary extensions for the house's detection columns, ten
 * reached no column a filter, a grouping or a rule can use. Same defect as
 * parseElasticECS one release ago, in the other encoding lane: the substance in
 * a sentence an analyst can read and nothing can match.
 *
 * `application` means the producing PROGRAM, and the chain filling it held
 * neither thing it was given. The dictionary defines `app` as the "application
 * level protocol" — its own examples are HTTP, HTTPS, SSHv2, Telnet, POP,
 * IMAP — and `requestClientApplication` as the User-Agent. Of the five corpus
 * CEF records that populated the column, FOUR held one of those: `HTTPS`
 * twice, `http` once, `Mozilla/5.0` once. The one record naming a real program,
 * Cortex XDR's `deviceProcessName=excel.exe`, left the column empty and spent
 * the value on the message.
 *
 * Two more things fell out of following those fields to where they land.
 *
 * `url.domain` was fabricated. A schemeless value was turned into
 * `http://placeholder${value}` so `new URL()` would accept it and the fake host
 * could be recognised and dropped — which only works when the value starts with
 * `/`. A WAF states the request as HOST plus path, and Incapsula's
 * `www.example.com/login.php` became the host `placeholderwww.example.com`. Two
 * corpus records were already storing one before this round touched anything:
 * `placeholdernews.example.com` and `placeholdermalware-site.example.com`. That
 * is the column a domain blocklist, a threat-intel lookup and every "requests
 * to <domain>" rule reads, and a fabricated hostname is worse than an absent
 * one — a lookup against it finds nothing instead of nothing being asked.
 *
 * And LEEF's `srcUserName`/`dstUserName` were read by neither chain, so a LEEF
 * record naming the actor in the spec's own source-user attribute had no user
 * at all — while the CEF lane one function over has always read
 * `suser`/`duser` into that column. The same logical field, two encodings, one
 * of them answering.
 *
 * Usage: npx tsx tests/the-cef-lane-keeps-what-the-record-states.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const get = (o: any, p: string): unknown => p.split(".").reduce((a: any, k) => a?.[k], o);

const CEF = (ext: string) => `CEF:0|AcmeCorp|AcmeGuard|4.2|100|Policy violation|6|${ext}`;
const LEEF = (ext: string) => `LEEF:2.0|AcmeCorp|AcmeGuard|4.2|100|\t${ext}`;
const cef = (ext: string): any => parseLogLine(CEF(ext)) ?? {};
const leef = (ext: string): any => parseLogLine(LEEF(ext)) ?? {};

console.log("\nthe cef lane keeps what the record states\n");

// ── 1. The dictionary's detection extensions reach `fields` ─────────────────
{
  const CASES: Array<[string, string, string, string | number]> = [
    ["fname — the file's name", "fname=payroll.csv", "fileName", "payroll.csv"],
    ["filePath — its location", "filePath=/srv/share/payroll.csv", "filePath", "/srv/share/payroll.csv"],
    ["deviceProcessName — the process the event is about", "deviceProcessName=excel.exe", "processName", "excel.exe"],
    ["sproc — the source process", "sproc=powershell.exe", "processName", "powershell.exe"],
    ["request — the URL asked for", "request=https://a.example/admin", "requestUrl", "https://a.example/admin"],
    ["requestMethod", "requestMethod=post", "httpMethod", "POST"],
    ["requestClientApplication — the User-Agent", "requestClientApplication=curl/7.68.0", "userAgent", "curl/7.68.0"],
    ["duser beside a suser — the target principal", "suser=helpdesk1 duser=svc_backup", "targetUser", "svc_backup"],
    ["destinationUserName, the dictionary's full name", "sourceUserName=helpdesk1 destinationUserName=svc_backup", "targetUser", "svc_backup"],
  ];
  for (const [name, ext, key, want] of CASES) {
    const got = cef(ext).fields?.[key];
    ok(got === want, `1: ${name} -> fields.${key} = ${JSON.stringify(want)} (got ${JSON.stringify(got)})`);
  }
  // The two that already worked, kept so a future narrowing cannot pass by
  // trading one for another.
  ok(cef("outcome=Failure").fields?.outcome === "failure", "1: outcome still normalises to the two decided values");
  ok(cef("src=203.0.113.9").fields?.signatureId === "100", "1: the signature id is still kept out of `category` and in `fields`");
}

// ── 2. What the lane refuses, with the corpus as the evidence ──────────────
{
  // `externalId` is "the ID used by the originating device" — the three real
  // corpus values are 305122, 123456 and 98. A vendor record id in EventID is
  // a confident wrong value in a column with a small known vocabulary.
  ok(cef("externalId=305122").fields?.eventId === undefined,
    "2: externalId is a vendor record id, not the Windows event code rules match on");
  // No column means "the process acted upon".
  ok(cef("dproc=lsass.exe").fields?.processName === undefined,
    "2: dproc — the destination process — does not become processName");
  ok(cef("sproc=powershell.exe dproc=lsass.exe").fields?.processName === "powershell.exe",
    "2: …and with both present the SOURCE process is the one named");
  // `oldFilePath` is where the file WAS before the event.
  ok(cef("oldFilePath=/tmp/stage.bin").fields?.filePath === undefined,
    "2: oldFilePath is the previous location, not the file's location");
  // Imperva sends duser with no suser and it is the acting database user;
  // FortiGate does the same. There the destination user is the actor, and it
  // already feeds `user` — calling it the target would state it twice.
  const lone = cef("duser=SVC_REPORTING");
  ok(lone.user === "SVC_REPORTING" && lone.fields?.targetUser === undefined,
    `2: duser WITHOUT a source user is the actor, not a target (user=${JSON.stringify(lone.user)}, targetUser=${JSON.stringify(lone.fields?.targetUser)})`);
}

// ── 3. The `application` column holds a program ─────────────────────────────
{
  ok(cef("app=chrome.exe").application === "chrome.exe",
    "3: app=chrome.exe is a program and stays — McAfee Endpoint Security sends exactly this");
  for (const p of ["HTTPS", "http", "SSHv2", "DNS", "smb", "Kerberos"]) {
    ok(cef(`app=${p}`).application === undefined,
      `3: app=${p} is an application-layer protocol, not an installed program`);
  }
  const ua = cef("requestClientApplication=Mozilla/5.0");
  ok(ua.application === undefined && ua.fields?.userAgent === "Mozilla/5.0",
    `3: the User-Agent goes to fields.userAgent and NOT to application (application=${JSON.stringify(ua.application)})`);
  // One value does not fill two columns: the producing program and the process
  // a rule matches on are different questions.
  const dpn = cef("deviceProcessName=excel.exe");
  ok(dpn.fields?.processName === "excel.exe" && dpn.application === undefined,
    `3: deviceProcessName is the process, filed once (application=${JSON.stringify(dpn.application)})`);
}

// ── 4. LEEF names the same principals, and now reads them ──────────────────
{
  ok(leef("srcUserName=helpdesk1").user === "helpdesk1",
    "4: LEEF srcUserName reaches the user column, as CEF's suser always has");
  ok(leef("dstUserName=svc_backup").user === "svc_backup",
    "4: …and dstUserName does when it is the only principal named");
  const both = leef("srcUserName=helpdesk1\tdstUserName=svc_backup");
  ok(both.user === "helpdesk1" && both.fields?.targetUser === "svc_backup",
    `4: with both, the source user is the actor and the destination user the target (${JSON.stringify(both.user)}/${JSON.stringify(both.fields?.targetUser)})`);
  ok(leef("usrName=helpdesk1\tdstUserName=svc_backup").user === "helpdesk1",
    "4: usrName still wins — the new keys are appended, so no record changes meaning");
  ok(leef("dstUserName=svc_backup").fields?.targetUser === undefined,
    "4: a lone dstUserName is not its own target, the same rule as the CEF lane");
}

// ── 5. url.domain is never a hostname that exists nowhere ───────────────────
// Each case states what the record said and nothing more: a scheme only where
// one was given, a domain only where a host was named, and no derived parts at
// all for a value that is not a URL.
{
  const u = (requestUrl: string): any => normalizeParsedLine({ fields: { requestUrl } } as any, undefined, undefined)?.url ?? {};
  const CASES: Array<[string, string, Record<string, unknown>]> = [
    ["a whole URL", "https://portal.example.com/admin/export?all=1",
      { domain: "portal.example.com", path: "/admin/export", query: "all=1", scheme: "https", full: "https://portal.example.com/admin/export?all=1" }],
    ["host plus path, no scheme — the WAF shape that fabricated a domain", "www.example.com/login.php",
      { domain: "www.example.com", path: "/login.php", scheme: undefined, full: undefined }],
    ["a bare path", "/login.php", { domain: undefined, path: "/login.php" }],
    ["a host alone", "example.com", { domain: "example.com", path: undefined }],
    ["a host with a port", "malware.example.com:8080/x.exe", { domain: "malware.example.com", port: 8080, path: "/x.exe" }],
    ["an address plus path", "10.20.30.40/admin", { domain: "10.20.30.40", path: "/admin" }],
    ["a Windows path misfiled as a URL", "C:\\Windows\\System32\\x.exe", { domain: undefined, path: undefined, scheme: undefined }],
    ["a bare token", "login", { domain: undefined, path: undefined }],
  ];
  for (const [name, value, want] of CASES) {
    const got = u(value);
    for (const [k, v] of Object.entries(want)) {
      ok(got[k] === v, `5: ${name} — url.${k} = ${JSON.stringify(v)} (got ${JSON.stringify(got[k])})`);
    }
    ok(typeof got.domain !== "string" || !got.domain.startsWith("placeholder"),
      `5: ${name} — the domain is not a fabricated placeholder host`);
  }
}

// ── 6. …and all of it reaches the tree an analyst searches ──────────────────
// A field that stops at `fields` is not searchable yet, so the gate follows a
// realistic WAF record all the way through the normalizer.
{
  const line = CEF("act=block src=203.0.113.44 dst=10.0.0.60 dpt=443 proto=TCP"
    + " suser=helpdesk1 duser=svc_backup fname=login.php filePath=/var/www/html/login.php"
    + " deviceProcessName=httpd request=www.example.com/login.php requestMethod=POST"
    + " requestClientApplication=Mozilla/5.0 app=HTTPS outcome=Failure msg=SQL injection blocked");
  const r: any = parseLogLine(line);
  ok(r?.parserUsed === "cef", `6: the record reaches the generic CEF lane (${r?.parserUsed})`);
  const np = normalizeParsedLine(r, undefined, line);
  const WANT: Array<[string, unknown]> = [
    ["process.name", "httpd"],
    ["file.name", "login.php"],
    ["file.path", "/var/www/html/login.php"],
    ["file.directory", "/var/www/html"],
    ["url.original", "www.example.com/login.php"],
    ["url.domain", "www.example.com"],
    ["url.path", "/login.php"],
    ["http.request.method", "POST"],
    ["user_agent.original", "Mozilla/5.0"],
    ["user.target.name", "svc_backup"],
    ["user.name", "helpdesk1"],
    ["event.outcome", "failure"],
  ];
  for (const [p, v] of WANT) ok(get(np, p) === v, `6: normalized ${p} = ${JSON.stringify(v)} (got ${JSON.stringify(get(np, p))})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the CEF and LEEF lanes keep what the record states");
