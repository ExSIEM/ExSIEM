/**
 * UEBA / BLADE detector correctness — three fixes in server/uebaEngine.ts, tested
 * behaviorally against the REAL detector functions (exported via DETECTORS; they
 * run purely on the passed logs array, no DB).
 *
 * #1 HIGH (silent FN) — password spraying (T1110.003) was structurally
 *    undetectable. detectBruteForce grouped by TARGET USER and required ≥5
 *    failures/user; a spray is ~1 failure against MANY accounts from one source, so
 *    every per-user group was skipped and nothing fired. Added a source-keyed
 *    distinct-target-account aggregation.
 *
 * #5 MEDIUM (FP + coverage) — detectCredentialDumping matched bare `sam\b`, so the
 *    NAME "sam" ("user sam logged in", host SAM01) raised a CRITICAL offense; and it
 *    missed common dumping tools (procdump/comsvcs/secretsdump/dcsync/nanodump). SAM
 *    now needs a dumping context; the tool keywords were added.
 *
 * #6 MEDIUM (FP) — detectLogClearing matched `rm.*\.log` (fired on "confiRMed …
 *    app.log") and bare `1102` (any substring). `rm` is now command-bounded and
 *    1102 requires a log/audit/security context.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const mod: any = await import("../server/uebaEngine.ts");
const DETECTORS = mod.DETECTORS as { name: string; fn: (t: string, logs: any[]) => any[] }[];
const detector = (name: string) => DETECTORS.find(d => d.name === name)!.fn;

const authFail = (user: string, ip: string, id: string) =>
  ({ id, category: "authentication", message: "authentication failure - invalid credentials", user, sourceIp: ip });

console.log("\n=== #1 password spraying: one source, many accounts, ~1 failure each ===");
{
  const brute = detector("brute_force");
  // 12 distinct accounts, one failed attempt each, from a single source IP.
  const logs = Array.from({ length: 12 }, (_, i) => authFail(`user${i}`, "10.0.0.5", `s${i}`));
  const out = brute("t1", logs);
  const spray = out.find((a: any) => a.detectorName === "password_spray");
  ok(!!spray, "a spray of 12 accounts from one source fires password_spray (was silently missed)");
  ok(spray?.mitreTechniqueId === "T1110.003", "labeled T1110.003 Password Spraying");
  ok(spray?.evidence?.distinctUsers === 12, "reports 12 distinct targeted accounts");
  ok(spray?.entityId === "10.0.0.5", "keyed on the source, not a single user");
}
{
  const brute = detector("brute_force");
  // Below the distinct-account floor → no spray.
  const logs = Array.from({ length: 6 }, (_, i) => authFail(`user${i}`, "10.0.0.5", `s${i}`));
  const out = brute("t1", logs);
  ok(!out.some((a: any) => a.detectorName === "password_spray"), "6 accounts (< floor) does not fire spray (no FP)");
}
{
  const brute = detector("brute_force");
  // Classic per-user brute force still fires (regression guard).
  const logs = Array.from({ length: 7 }, (_, i) => authFail("victim", "10.0.0.9", `b${i}`));
  const out = brute("t1", logs);
  ok(out.some((a: any) => a.entityId === "victim" && (a.detectorName === "brute_force" || a.detectorName === "password_spray")),
    "≥5 failures against one account still fires (per-user detector intact)");
}

console.log("\n=== #5 credential dumping: name 'sam' no longer a critical FP; tools now covered ===");
{
  const cd = detector("credential_dumping");
  ok(cd("t1", [{ id: "1", message: "user sam logged in successfully", source: "dc01" }]).length === 0,
    "'user sam logged in' does NOT fire (bare sam\\b FP fixed)");
  ok(cd("t1", [{ id: "1", message: "host SAM01 heartbeat ok", source: "sam01" }]).length === 0,
    "a host named SAM01 does NOT fire");
  ok(cd("t1", [{ id: "1", message: "Access to lsass.exe by procdump", sourceIp: "10.0.0.2" }]).length > 0,
    "procdump against lsass fires (coverage)");
  ok(cd("t1", [{ id: "1", message: "reg save hklm\\sam c:\\temp\\sam.hive", sourceIp: "10.0.0.2" }]).length > 0,
    "reg save hklm\\sam fires (SAM in a dumping context)");
  ok(cd("t1", [{ id: "1", message: "secretsdump.py ran against host", sourceIp: "10.0.0.2" }]).length > 0,
    "secretsdump fires (was a silent miss)");
  ok(cd("t1", [{ id: "1", message: "mimikatz sekurlsa::logonpasswords", sourceIp: "10.0.0.2" }]).length > 0,
    "mimikatz still fires (no regression)");
}

console.log("\n=== #6 log clearing: benign .log writes and stray 1102 no longer critical FPs ===");
{
  const lc = detector("log_clearing");
  ok(lc("t1", [{ id: "1", message: "Confirmed backup written to /var/log/app.log", source: "h1" }]).length === 0,
    "'Confirmed backup … app.log' does NOT fire (rm-inside-word FP fixed)");
  ok(lc("t1", [{ id: "1", message: "transfer complete: 1102 bytes sent", source: "h1" }]).length === 0,
    "a stray '1102 bytes' does NOT fire (needs log/audit/security context)");
  ok(lc("t1", [{ id: "1", message: "wevtutil cl Security", source: "h1", user: "adm" }]).length > 0,
    "wevtutil cl Security fires (real clear)");
  ok(lc("t1", [{ id: "1", message: "Windows Security event id 1102: audit log was cleared", source: "h1" }]).length > 0,
    "event 1102 WITH security context fires");
  ok(lc("t1", [{ id: "1", message: "rm /var/log/auth.log", source: "h1", user: "root" }]).length > 0,
    "an actual 'rm …auth.log' command fires");
}

console.log("\n=== privilege escalation: a single decisive group-add fires; lone weak keyword does not ===");
{
  const pe = detector("privilege_escalation");
  // One decisive event: adding an account to local administrators.
  ok(pe("t1", [{ id: "1", message: "net localgroup administrators attacker /add", user: "svc", sourceIp: "10.0.0.3" }]).length > 0,
    "a single 'net localgroup administrators … /add' fires (was silently missed at the ≥2 gate)");
  ok(pe("t1", [{ id: "1", message: "Windows event 4728: member added to a security-enabled global group", user: "svc" }]).length > 0,
    "a single event 4728 (added to privileged group) fires");
  // A lone LOW-fidelity keyword still needs a second event (noise control).
  ok(pe("t1", [{ id: "1", message: "user ran sudo for root shell", user: "dev" }]).length === 0,
    "a single low-fidelity 'sudo' event does NOT fire on its own");
  ok(pe("t1", [
    { id: "1", message: "user ran sudo root", user: "dev" },
    { id: "2", message: "runas administrator", user: "dev" },
  ]).length > 0, "two low-fidelity events still fire (≥2 gate intact)");
  // A stray '4672' substring in an unrelated log no longer trips it alone.
  ok(pe("t1", [{ id: "1", message: "transfer of 4672 bytes complete", user: "dev" }]).length === 0,
    "a stray '4672 bytes' does NOT fire (event ids are word-bounded, single low-fidelity)");
  const out = pe("t1", [{ id: "1", message: "net localgroup administrators attacker /add", user: "svc" }]);
  ok(out[0]?.severity === "high" && out[0]?.evidence?.decisive === true, "a decisive single event is labeled high + decisive:true");
}

console.log(`\n=== ueba-detectors: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ password spraying is detected; credential-dumping/log-clearing no longer raise critical FPs and cover more tools.");
process.exit(0);
