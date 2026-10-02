/**
 * An ECS record states the process, the file, the URL and the target principal.
 * None of them reached the column an analyst searches.
 *
 * The only thing looking for a detection field in a JSON record was
 * `_extractDetectionFields`, a regex over TEXT — and a regex cannot see a key's
 * PARENT. So it finds a field whose leaf key is distinctive (`command_line`,
 * `CommandLine`, `method`, `status_code`) and misses every field where ECS puts
 * a generic leaf under a meaningful parent. Measured over seventeen real shapes:
 * Sysmon's flat keys all arrived, ECS's nested ones mostly did not — 9 lost,
 * every one a parent/leaf pair:
 *
 *   process.name   process.parent.name   event.code   http.response.status_code
 *   url.full   user_agent.original   file.name   file.path   user.target.name
 *
 * More alternations would not have closed it. `name` under `process` is a
 * process and `name` under `user` is a principal; a pattern matching a bare
 * `"name":` would file one as the other. The parent is the information.
 *
 * And `parseElasticECS` — the parser named for this schema, fed by a
 * first-class shipper — emitted NO structured fields at all. It spends the
 * process name, the executable, the file path and the hashes on a prose message
 * string (`process=… image=… file=… hash=…`), which an analyst can read and
 * nothing can filter, group or match a rule against. The three fields that did
 * survive got there by accident, through the text regex finding a leaf key it
 * happened to know.
 *
 * This is not a cosmetic column. logNormalizer's alias map turns each of these
 * keys into the ECS tree every search, pivot and rule runs on — processName ->
 * process_name -> process.name, requestUrl -> url, targetUser ->
 * TargetUserName. So an ECS record naming `powershell.exe` reached storage with
 * process.name EMPTY.
 *
 * A third defect surfaced on the way to the column. The normalizer derives
 * file.path, file.name, file.directory and file.extension from ONE value, and
 * its key list put `filename` ahead of `file_path` — so a parser that emitted
 * both (pack16's PAM and EDR readers, nine CEF paths, now this one) had
 * file.path set to a bare basename and file.directory left empty. ECS defines
 * file.path as the full path, and the directory is what a staging- or
 * exfil-location rule groups by.
 *
 * Usage: npx tsx tests/an-ecs-record-keeps-its-detection-fields.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { _ecsDetectionFields } = await import("../server/parsers/common");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const get = (o: any, p: string): unknown => p.split(".").reduce((a: any, k) => a?.[k], o);

console.log("\nan ecs record keeps its detection fields\n");

// ── 1. The nested shapes the text regex could not see ───────────────────────
// `some_unique_marker_xyz` is claimed by nothing, so only the generic JSON
// reader answers — this is the path a shipper's ECS-shaped output takes when it
// carries no `event.category` for parseElasticECS to recognise.
{
  const probe = (o: Record<string, unknown>) =>
    parseLogLine(JSON.stringify({ some_unique_marker_xyz: "v", msg: "something happened on the host", ...o }))?.fields ?? {};

  const CASES: Array<[string, Record<string, unknown>, string, string | number]> = [
    ["ECS process.name", { process: { name: "powershell.exe" } }, "processName", "powershell.exe"],
    ["ECS process.executable as the fallback", { process: { executable: "/usr/bin/curl" } }, "processName", "/usr/bin/curl"],
    ["ECS process.parent.name", { process: { parent: { name: "winword.exe" } } }, "parentProcess", "winword.exe"],
    ["ECS process.command_line", { process: { command_line: "powershell -enc ABC" } }, "commandLine", "powershell -enc ABC"],
    ["ECS event.code", { event: { code: "4625" } }, "eventId", 4625],
    ["ECS file.name", { file: { name: "payroll.csv" } }, "fileName", "payroll.csv"],
    ["ECS file.path", { file: { path: "/srv/share/payroll.csv" } }, "filePath", "/srv/share/payroll.csv"],
    ["ECS url.full", { url: { full: "https://a.example/admin" } }, "requestUrl", "https://a.example/admin"],
    ["ECS user_agent.original", { user_agent: { original: "curl/7.68.0" } }, "userAgent", "curl/7.68.0"],
    ["ECS user.target.name", { user: { target: { name: "svc_backup" } } }, "targetUser", "svc_backup"],
    ["ECS http.request.method", { http: { request: { method: "post" } } }, "httpMethod", "POST"],
    ["ECS http.response.status_code", { http: { response: { status_code: 403 } } }, "httpStatus", 403],
    ["ECS threat.technique.id as an array", { threat: { technique: { id: ["T1486"] } } }, "mitreTechniqueId", "T1486"],
    ["ECS event.outcome", { event: { outcome: "failure" } }, "outcome", "failure"],
  ];
  for (const [name, obj, key, want] of CASES) {
    const got = (probe(obj) as any)[key];
    ok(got === want, `1: ${name} reaches fields.${key} (want ${JSON.stringify(want)}, got ${JSON.stringify(got)})`);
  }

  // The flat shapes that always worked, kept so a future narrowing cannot pass
  // by trading one encoding for the other. These come from the text regex, and
  // the structured read merges OVER it rather than replacing it.
  const FLAT: Array<[string, Record<string, unknown>, string]> = [
    ["Sysmon Image", { Image: "C:\\Windows\\System32\\cmd.exe" }, "processName"],
    ["Sysmon CommandLine", { CommandLine: "cmd /c whoami" }, "commandLine"],
    ["Sysmon ParentImage", { ParentImage: "C:\\winword.exe" }, "parentProcess"],
    ["a numeric EventID", { EventID: 4625 }, "eventId"],
    ["Windows LogonType", { LogonType: 3 }, "logonType"],
  ];
  for (const [name, obj, key] of FLAT) {
    ok((probe(obj) as any)[key] !== undefined, `1: ${name} still reaches fields.${key}`);
  }
}

// ── 2. parseElasticECS emits structured fields, not just prose ──────────────
{
  const line = JSON.stringify({
    "@timestamp": "2026-03-04T11:02:13.441Z",
    event: { code: "4688", category: ["process"], action: "start", kind: "event", outcome: "success" },
    process: { name: "powershell.exe", command_line: "powershell -enc SQBFAFgA", parent: { name: "winword.exe" } },
    user: { name: "amcguire", target: { name: "svc_backup" } },
    file: { name: "payroll.csv", path: "C:\\share\\payroll.csv" },
    url: { full: "https://evil.example/stage2.ps1" },
    http: { request: { method: "POST" }, response: { status_code: 403 } },
    user_agent: { original: "curl/7.68.0" },
    host: { name: "WK-4411" },
  });
  const r: any = parseLogLine(line);
  ok(r?.parserUsed === "elastic-ecs", `2: the record reaches parseElasticECS (${r?.parserUsed})`);
  const f = r?.fields ?? {};
  const WANT: Array<[string, string | number]> = [
    ["processName", "powershell.exe"], ["parentProcess", "winword.exe"],
    ["commandLine", "powershell -enc SQBFAFgA"], ["eventId", 4688],
    ["fileName", "payroll.csv"], ["filePath", "C:\\share\\payroll.csv"],
    ["requestUrl", "https://evil.example/stage2.ps1"], ["userAgent", "curl/7.68.0"],
    ["targetUser", "svc_backup"], ["httpMethod", "POST"], ["httpStatus", 403],
    ["outcome", "success"],
  ];
  for (const [k, v] of WANT) ok(f[k] === v, `2: fields.${k} = ${JSON.stringify(v)} (got ${JSON.stringify(f[k])})`);
}

// ── 3. …and they reach the tree an analyst actually searches ────────────────
// The point of the fields map is the ECS tree logNormalizer builds from it. A
// field that stops at `fields` is not yet searchable, so the gate follows it all
// the way rather than stopping at the parser's return value.
{
  const line = JSON.stringify({
    "@timestamp": "2026-03-04T11:02:13.441Z",
    event: { code: "4688", category: ["process"], action: "start", kind: "event" },
    process: { name: "powershell.exe", command_line: "powershell -enc SQBFAFgA", parent: { name: "winword.exe" } },
    user: { name: "alice", target: { name: "svc_backup" } },
    file: { name: "payroll.csv", path: "C:\\share\\payroll.csv" },
    url: { full: "https://evil.example/stage2.ps1" },
    http: { request: { method: "POST" }, response: { status_code: 403 } },
    user_agent: { original: "curl/7.68.0" }, host: { name: "WK-4411" },
  });
  const np = normalizeParsedLine(parseLogLine(line) as any, undefined, line);
  const WANT: Array<[string, unknown]> = [
    ["process.name", "powershell.exe"],
    ["process.parent.name", "winword.exe"],
    ["process.command_line", "powershell -enc SQBFAFgA"],
    ["file.path", "C:\\share\\payroll.csv"],
    ["file.name", "payroll.csv"],
    ["file.directory", "C:\\share"],
    ["url.full", "https://evil.example/stage2.ps1"],
    ["user_agent.original", "curl/7.68.0"],
    ["user.target.name", "svc_backup"],
    ["http.request.method", "POST"],
    ["http.response.status_code", 403],
    ["winlog.event_id", 4688],
    ["user.name", "alice"],
  ];
  for (const [p, v] of WANT) ok(get(np, p) === v, `3: normalized ${p} = ${JSON.stringify(v)} (got ${JSON.stringify(get(np, p))})`);
}

// ── 4. What it refuses, and why that is not an oversight ────────────────────
// A wrong value in one of these columns is worse than an empty one: an empty
// column cannot be counted, while a GUID sitting in EventID is believed.
{
  const f = (o: Record<string, unknown>) => (_ecsDetectionFields(o) ?? {}) as any;
  ok(f({ event: { id: "8f2c1e40-6b4d-4e9a-9f31-7c2d0a5b1e88" } }).eventId === undefined,
    "4: ECS event.id — a unique event GUID — is NOT read as the Windows event code");
  ok(f({ event: { code: "4625" } }).eventId === 4625,
    "4: …while event.code, which is that code, is");
  ok(f({ event: { outcome: "unknown" } }).outcome === undefined,
    "4: event.outcome `unknown` is the product saying it does not know, not a failure");
  ok(f({ threat: { technique: { id: "lateral movement" } } }).mitreTechniqueId === undefined,
    "4: a technique id that is not one is refused rather than stored as an id");
  ok(f({ http: { response: { status_code: 9999 } } }).httpStatus === undefined,
    "4: a status code outside 100-599 is not an HTTP status");
  ok(f({ http: { request: { method: "GET /admin HTTP/1.1" } } }).httpMethod === undefined,
    "4: a whole request line is not a method");
  ok(f({ user: { name: "alice" } }).targetUser === undefined,
    "4: user.name is the ACTOR — it does not become the target principal");
  ok(f({ process: { pid: 7712 } }).processName === undefined,
    "4: a pid is not a process name");
  ok(_ecsDetectionFields({ message: "nothing structured here" }) === undefined,
    "4: a record stating none of these fields yields no map at all, rather than an empty one");
}

// ── 5. file.path is a path, and the file keeps its name ─────────────────────
// All four of file.path/name/directory/extension come from ONE value, so
// choosing it wrongly renames the file. The three cases are: the same file
// stated twice, a DIRECTORY plus a name (CrowdStrike Falcon, CrowdStrike
// LogScale and Defender XDR all spell `FilePath` as the containing folder), and
// two values naming different files.
{
  const resolve = (fields: Record<string, unknown>) => {
    const np = normalizeParsedLine({ fields: fields as any }, undefined, undefined);
    return { path: get(np, "file.path"), name: get(np, "file.name"), dir: get(np, "file.directory"), ext: get(np, "file.extension") };
  };

  const same = resolve({ fileName: "report.docx", filePath: "C:\\Users\\mturner\\Documents\\report.docx" });
  ok(same.path === "C:\\Users\\mturner\\Documents\\report.docx" && same.name === "report.docx"
    && same.dir === "C:\\Users\\mturner\\Documents" && same.ext === "docx",
    `5: a full path stated beside its basename wins (${JSON.stringify(same)})`);

  const dirPlusName = resolve({ fileName: "procdump64.exe", filePath: "\\Device\\HarddiskVolume3\\Users\\amcguire\\Downloads" });
  ok(dirPlusName.path === "\\Device\\HarddiskVolume3\\Users\\amcguire\\Downloads\\procdump64.exe"
    && dirPlusName.name === "procdump64.exe" && dirPlusName.ext === "exe"
    && dirPlusName.dir === "\\Device\\HarddiskVolume3\\Users\\amcguire\\Downloads",
    `5: a directory beside a name is joined — the file keeps its name and extension (${JSON.stringify(dirPlusName)})`);

  const disagree = resolve({ fileName: "a.csv", filePath: "/srv/share/b.csv" });
  ok(disagree.name === "a.csv" && disagree.path === "a.csv",
    `5: two values naming DIFFERENT files are not spliced into a path that exists nowhere (${JSON.stringify(disagree)})`);

  const nameOnly = resolve({ fileName: "lonely.csv" });
  ok(nameOnly.path === "lonely.csv" && nameOnly.name === "lonely.csv" && nameOnly.dir === undefined,
    `5: a bare name on its own is unchanged (${JSON.stringify(nameOnly)})`);
}

// ── 6. The reader survives a wrong type at every ECS parent ─────────────────
// It runs inside the generic reader, which is the last thing between a record
// and `raw` — the lesson of the previous round, where `typeof null === "object"`
// cost ten parsers their records. Every parent here is attacker- or
// exporter-controlled, and a throw costs the whole record.
{
  const PARENTS = ["process", "event", "file", "url", "user", "user_agent", "http", "threat"];
  const WRONG: Array<[string, unknown]> = [["null", null], ["a number", 42], ["an array", ["x"]],
    ["a string", "powershell.exe"], ["true", true]];
  let threw = "";
  for (const p of PARENTS) {
    for (const [, v] of WRONG) {
      try { _ecsDetectionFields({ [p]: v, message: "x" }); } catch (e: any) { threw = `${p}=${String(e?.message).slice(0, 60)}`; }
    }
  }
  ok(threw === "", `6: no wrong type at any of the ${PARENTS.length} ECS parents throws (${threw})`);
  // Nested one level deeper, where the parent is fine and the child is not.
  let threw2 = "";
  for (const [, v] of WRONG) {
    for (const o of [{ process: { parent: v } }, { user: { target: v } }, { http: { request: v } },
                     { http: { response: v } }, { threat: { technique: v } }]) {
      try { _ecsDetectionFields({ ...o, message: "x" }); } catch (e: any) { threw2 = String(e?.message).slice(0, 60); }
    }
  }
  ok(threw2 === "", `6: nor at a nested child (${threw2})`);
  // And a wrong type yields NOTHING rather than a coerced value.
  ok((_ecsDetectionFields({ process: { name: 4688 } }) ?? {}).processName === undefined,
    "6: a numeric process.name is not stringified into the column");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ an ECS record's detection fields reach the column an analyst searches");
