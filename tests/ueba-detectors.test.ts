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

console.log("\n=== beaconing: a slow (20-min) regular beacon now fires; bulk-import does not ===");
{
  const beacon = detector("beaconing");
  const base = 1_700_000_000_000;
  const iv = 20 * 60_000; // 20-min interval — was rejected by the old <10min upper bound
  const logs = Array.from({ length: 6 }, (_, i) => ({
    id: "b" + i, sourceIp: "10.0.0.5", destinationIp: "203.0.113.9",
    timestamp: new Date(base + i * iv),
  }));
  const out = beacon("t1", logs);
  ok(out.some((a: any) => a.detectorName === "beaconing"), "a regular 20-min beacon fires (was silently missed: interval > old 10-min bound)");
  // Bulk import: all identical timestamps → interval ~0 → must NOT fire.
  const bulk = Array.from({ length: 6 }, (_, i) => ({ id: "z" + i, sourceIp: "10.0.0.5", destinationIp: "203.0.113.9", timestamp: new Date(base) }));
  ok(beacon("t1", bulk).length === 0, "a bulk import (identical timestamps) does NOT fire (degenerate-interval guard intact)");
  // Too few samples still doesn't fire.
  const few = Array.from({ length: 3 }, (_, i) => ({ id: "f" + i, sourceIp: "10.0.0.5", destinationIp: "203.0.113.9", timestamp: new Date(base + i * iv) }));
  ok(beacon("t1", few).length === 0, "fewer than 5 samples does not fire");
}

console.log("\n=== impossible travel: internal/same-egress no longer FP; distinct public fires (downgraded) ===");
{
  const it = detector("impossible_travel");
  const base = 1_700_000_000_000;
  const login = (ip: string, min: number, id: string) =>
    ({ id, user: "alice", sourceIp: ip, message: "user login succeeded", timestamp: new Date(base + min * 60_000) });

  // These addresses are deliberately NOT the RFC 5737 documentation ranges
  // (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). This block used to use them
  // as stand-ins for "a public IP", and then EX63-006 hardened
  // isPrivateOrReservedIp to classify TEST-NET as reserved — correctly, since a
  // documentation address is never a real client location. The detector filters
  // on exactly that predicate, so every one of these logins was being dropped
  // before any travel logic ran.
  //
  // That broke the positive case loudly, but it did something worse to the two
  // negative cases below: they kept passing for the WRONG REASON. "same /24
  // egress pool does NOT fire" would have passed with sameEgressBlock() deleted
  // entirely, because both addresses were discarded as reserved long before the
  // /24 comparison. A test that cannot fail is not protection. Real routable
  // addresses put the assertions back on the logic they name.
  const A1 = "93.184.216.34";    // public
  const A2 = "93.184.216.60";    // public, SAME /24 as A1 — exercises sameEgressBlock
  const B1 = "104.16.132.229";   // public, different network from A1

  // Two DISTINCT public networks 3 min apart → fires, but at high (not critical).
  const pub = it("t1", [login(A1, 0, "1"), login(B1, 3, "2")]);
  ok(pub.length > 0, "distinct public IPs minutes apart still fires");
  ok(pub[0]?.severity === "high", "≤5-min gap is downgraded critical→high (geo-inferred)");
  ok(pub[0]?.evidence?.geoVerified === false, "the anomaly is flagged geoVerified:false");
  // A >5-min gap keeps firing but drops a step — pins the severity boundary, which
  // nothing covered while the whole block was being filtered out.
  const slower = it("t1", [login(A1, 0, "1"), login(B1, 20, "2")]);
  ok(slower[0]?.severity === "medium", ">5-min gap is medium, not high (severity boundary)");
  // Internal IP change (VPN/NAT/DHCP) → not travel.
  ok(it("t1", [login("10.0.0.4", 0, "1"), login("10.0.0.9", 2, "2")]).length === 0, "private↔private IP change does NOT fire");
  ok(it("t1", [login("10.0.0.4", 0, "1"), login(A1, 2, "2")]).length === 0, "a private endpoint in the pair does NOT fire (requires both public)");
  // Same public /24 (egress pool) → not travel. Both addresses are genuinely
  // public, so this now actually reaches sameEgressBlock().
  ok(it("t1", [login(A1, 0, "1"), login(A2, 2, "2")]).length === 0, "same /24 egress pool does NOT fire");
  // A reserved/documentation address is not a location either — pins EX63-006.
  ok(it("t1", [login("203.0.113.5", 0, "1"), login("198.51.100.7", 2, "2")]).length === 0,
     "RFC 5737 documentation addresses are not treated as locations (EX63-006)");
}

console.log("\n=== source invariants: stddev floor, remote-access baseline, beacon window ===");
{
  const { readFileSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const __d = dirname(fileURLToPath(import.meta.url));
  const src = readFileSync(join(__d, "..", "server/uebaEngine.ts"), "utf8");
  // stddev floor: zScore takes minStddev and floors the divisor; count detectors pass 1.0.
  ok(/function zScore\(value: number, baseline: Baseline, minStddev = 0[,)]/.test(src), "zScore accepts a minStddev floor");
  // cross-sectional callers may lower the sample-count floor (peer-group cohorts
  // are gated by PEER_MIN_COHORT, not the longitudinal 10-bucket minimum).
  ok(/minCount = 10\)/.test(src), "zScore accepts a minCount floor (default 10)");
  ok(/zScore\(v, cohort, 1\.0, PEER_MIN_COHORT\)/.test(src), "peer-group scoring passes its own cohort floor — 5-9-user tenants were silently dead before");
  ok(/const stddev = Math\.max\(baseline\.stddev, minStddev\)/.test(src), "zScore floors the divisor at minStddev");
  ok((src.match(/zScore\([^)]*, 1\.0\)/g) || []).length >= 5, "the count-based z-detectors pass the 1.0 floor");
  ok(/zScore\(cycleRate, baseline\)/.test(src), "the brute-force fail-RATE zScore is left unfloored (a 1.0 floor would zero it)");
  // Remote-access dedicated baseline.
  ok(/existing\.baselines\.remoteDestsPerHour = buildBaseline/.test(src), "a same-predicate remoteDestsPerHour baseline is built");
  ok(/const baseline = profile\?\.baselines\.remoteDestsPerHour;/.test(src), "detectAbnormalRemoteAccess scores against remoteDestsPerHour (not all-dests)");
  // Beacon wider window.
  ok(/BEACON_WINDOW_MINUTES: 240/.test(src), "a 4h beacon window is configured");
  ok(/detector\.name === "beaconing"\s*\?\s*detector\.fn\(tenantId, beaconLogs\)/.test(src), "beaconing runs over the wider beaconLogs window");
  ok(/intervalBaseline\.mean <= 3600000/.test(src), "the beacon interval upper bound is raised to 60min");
}

console.log(`\n=== ueba-detectors: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ password spraying is detected; credential-dumping/log-clearing no longer raise critical FPs and cover more tools.");
process.exit(0);
