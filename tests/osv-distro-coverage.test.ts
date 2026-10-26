/**
 * A host nothing assessed does not look like a host that came back clean.
 *
 * mapOsToEcosystem returned null for the entire Red Hat family, so a package
 * scan on those hosts stopped before it started: the scanner logged a line,
 * returned 0, and the Agent Hub then showed the host exactly as it shows a
 * genuinely clean Ubuntu box — inventory reported, no findings, assessed. An
 * operator reading that page had no way to tell "we checked and it is fine"
 * from "nothing here can be checked".
 *
 * Two changes, proven here with no network and no database:
 *   1. Red Hat Enterprise Linux is now assessed — OSV carries Red Hat's own
 *      advisories. CentOS, Oracle Linux, Amazon Linux and Fedora are NOT
 *      silently pointed at Red Hat's feed instead: their build strings differ
 *      on purpose and a wrong fixed-in version is worse than an honest gap.
 *   2. Every host the OS-package path cannot assess says so — osvCoverage
 *      gives the reason, the Agent Hub marks it "OS not covered" and counts it
 *      separately, and the vulnerability report's coverage section names the
 *      distributions that are and are not matched.
 *
 * Run:  npx tsx tests/osv-distro-coverage.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mapOsToEcosystem, osvCoverage } from "../server/vulnScanner";
import { assembleAgentVulnerabilityStatus, type HostFindingSummary, type HostInventorySummary } from "../server/agentHubStatus";
import { coverageNotes } from "../server/vulnerabilityReport";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0; let failed = 0; const failures: string[] = [];
function ok(cond: any, msg: string): void { if (cond) passed++; else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); } }
function eq(actual: any, expected: any, msg: string): void {
  ok(actual === expected, `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

section("1. Red Hat Enterprise Linux is assessed; its rebuilds are not quietly matched against it");
{
  eq(mapOsToEcosystem("Red Hat Enterprise Linux 9.3 (Plow)"), "Red Hat", "RHEL maps to OSV's Red Hat ecosystem");
  eq(mapOsToEcosystem("Red Hat Enterprise Linux Server release 7.9"), "Red Hat", "…including the older product name");
  eq(mapOsToEcosystem("rhel 8"), "Red Hat", "…and the short form the agent sometimes reports");
  ok(!String(mapOsToEcosystem("Red Hat Enterprise Linux 9.3")).includes(":"),
    "the ecosystem is the family, with no release suffix — the host's own release (RHEL 9's mainline entries) is matched apart, by hostReleaseOf");

  for (const os of ["CentOS Linux release 7.9.2009 (Core)", "CentOS Stream 9",
    "Oracle Linux Server 8.9", "Amazon Linux 2", "Amazon Linux release 2023", "Fedora Linux 39 (Server Edition)"]) {
    eq(mapOsToEcosystem(os), null, `no ecosystem is invented for ${os.split(" ")[0]} ${os.includes("Stream") ? "Stream" : ""}`.trim());
    const c = osvCoverage(os);
    eq(c.covered, false, `…and coverage says so for ${os.slice(0, 24)}`);
    ok((c as any).reason && (c as any).reason.length > 20, `…with a reason an operator can act on: ${(c as any).reason?.slice(0, 70)}`);
  }
  ok(/build strings differ/.test((osvCoverage("CentOS Linux 7") as any).reason),
    "the CentOS reason explains why it is not matched against Red Hat rather than just saying no");
  ok(/ELSA/.test((osvCoverage("Oracle Linux 8") as any).reason), "Oracle's reason names its own advisory stream");
  ok(/ALAS/.test((osvCoverage("Amazon Linux 2") as any).reason), "…and Amazon's names ALAS");

  // The distributions that already worked still do.
  eq(mapOsToEcosystem("Ubuntu 22.04.3 LTS"), "Ubuntu:22.04", "Ubuntu is unchanged");
  eq(mapOsToEcosystem("Debian GNU/Linux 12 (bookworm)"), "Debian:12", "Debian is unchanged");
  eq(mapOsToEcosystem("Rocky Linux 9.3"), "Rocky Linux:9", "Rocky is unchanged");
  eq(osvCoverage("Ubuntu 22.04").covered, true, "a covered OS reports covered");
  eq((osvCoverage("Ubuntu 22.04") as any).ecosystem, "Ubuntu:22.04", "…with its ecosystem");
}

section("2. Windows and macOS report the right reason, not a generic one");
{
  const win = osvCoverage("Windows_NT 10.0.20348");
  eq(win.covered, false, "Windows has no OSV package ecosystem");
  ok(/missing security updates/.test((win as any).reason) && /MSRC/.test((win as any).reason),
    "…and the reason points at the path that DOES assess it, so nobody reads it as a gap");
  const mac = osvCoverage("Darwin 23.1.0");
  ok(/macOS/.test((mac as any).reason) && /matched against NVD by CPE/.test((mac as any).reason),
    "macOS names the path that DOES assess it: its applications matched against NVD");
  ok(/has not reported an operating system/.test((osvCoverage("") as any).reason), "an unknown OS says the agent has not reported one");
  ok(/no OSV package ecosystem is known/.test((osvCoverage("Plan 9") as any).reason), "anything else gets an honest catch-all");
}

section("3. the Agent Hub marks such a host 'OS not covered' instead of clean");
{
  const NOW = new Date("2026-09-18T12:00:00Z");
  const agents = [
    { id: "a1", name: "ubuntu-01", hostname: "ubuntu-01", operatingSystem: "Ubuntu 22.04.3 LTS", agentVersion: "2.1", status: "active", healthStatus: "healthy", lastHeartbeatAt: NOW, lastSeen: NOW, groupId: null },
    { id: "a2", name: "centos-01", hostname: "centos-01", operatingSystem: "CentOS Linux release 7.9.2009 (Core)", agentVersion: "2.1", status: "active", healthStatus: "healthy", lastHeartbeatAt: NOW, lastSeen: NOW, groupId: null },
    { id: "a3", name: "rhel-01", hostname: "rhel-01", operatingSystem: "Red Hat Enterprise Linux 9.3", agentVersion: "2.1", status: "active", healthStatus: "healthy", lastHeartbeatAt: NOW, lastSeen: NOW, groupId: null },
    { id: "a4", name: "win-01", hostname: "win-01", operatingSystem: "Windows_NT 10.0.20348", agentVersion: "2.1", status: "active", healthStatus: "healthy", lastHeartbeatAt: NOW, lastSeen: NOW, groupId: null },
    { id: "a5", name: "amzn-01", hostname: "amzn-01", operatingSystem: "Amazon Linux 2", agentVersion: "2.1", status: "active", healthStatus: "healthy", lastHeartbeatAt: NOW, lastSeen: NOW, groupId: null },
    { id: "a6", name: "mac-01", hostname: "mac-01", operatingSystem: "Darwin 23.1.0", agentVersion: "2.1", status: "active", healthStatus: "healthy", lastHeartbeatAt: NOW, lastSeen: NOW, groupId: null },
  ];
  const inv = (h: string): HostInventorySummary => ({ hostname: h, assetId: `as-${h}`, collectedAt: NOW, packages: 500, dependencies: 0, pendingUpdates: 0, pendingAvailable: h === "win-01" ? true : null });
  const inventoryByHost = agents.map((a) => inv(a.hostname));
  // Only the CentOS host has a finding — from a previous source — to prove a host
  // WITH findings is never demoted to "not covered".
  const findingsByHost: HostFindingSummary[] = [];
  const out = assembleAgentVulnerabilityStatus({
    agents, inventoryEnabled: new Map(agents.map((a) => [a.id, true])), inventoryByHost, findingsByHost,
    now: NOW, staleAfterSecs: 300, totalAgents: agents.length,
  });
  const row = (id: string) => out.agents.find((r) => r.id === id)!;
  eq(row("a1").assessment, "assessed", "an Ubuntu host with inventory and no findings is genuinely clean");
  eq(row("a3").assessment, "assessed", "…and so is a RHEL host, now that its packages are matched");
  eq(row("a4").assessment, "assessed", "a Windows host is assessed through its missing updates and its software, not marked uncovered");
  eq(row("a2").assessment, "os-unsupported", "a CentOS host with inventory and no findings is NOT called clean");
  eq(row("a5").assessment, "os-unsupported", "…nor is an Amazon Linux host");
  ok(/build strings differ/.test(row("a2").assessmentReason ?? ""), "…and the row carries the reason for the operator");
  eq(row("a1").assessmentReason, null, "a covered host carries no reason");
  eq(row("a6").assessment, "assessed", "…and neither is a macOS host, whose applications are matched against NVD");
  eq(out.fleet.osUnsupported, 2, "the fleet counts the uncovered hosts");
  eq(out.fleet.assessed, 4, "…and does not count them as assessed");

  // A host WITH findings is assessed whatever its OS: something did assess it.
  const withFinding = assembleAgentVulnerabilityStatus({
    agents: [agents[1]], inventoryEnabled: new Map([["a2", true]]), inventoryByHost: [inv("centos-01")],
    findingsByHost: [{ hostname: "centos-01", total: 1, critical: 1, high: 0, medium: 0, low: 0, unknown: 0, withCve: 1, withFix: 0, maxCvss: 9.1, lastScanAt: NOW, newLast7d: 1, osv: 0, osvDep: 1, windowsUpdate: 0 }],
    now: NOW, staleAfterSecs: 300, totalAgents: 1,
  });
  eq(withFinding.agents[0].assessment, "assessed", "a host with findings is assessed — a dependency scan works on any OS");
  eq(withFinding.fleet.osUnsupported, 0, "…and is not counted as uncovered");
}

section("4. the report's coverage section names what is and is not matched");
{
  const notes = coverageNotes([{ source: "osv" } as any], false);
  ok(notes.some((n) => /Red Hat Enterprise Linux/.test(n)), "the assessed distributions include Red Hat Enterprise Linux");
  const gap = notes.find((n) => /CentOS, Oracle Linux, Amazon Linux, Fedora/.test(n));
  ok(!!gap, "…and the unassessed ones are named rather than left to inference");
  ok(/is NOT assessed/.test(gap ?? "") && /OS not covered/.test(gap ?? ""),
    "…saying plainly that they are not assessed and how the Hub shows it");
}

section("5. wiring: the UI renders the state, and CI runs this");
{
  const page = readFileSync(join(ROOT, "client/src/pages/agent-hub.tsx"), "utf8");
  ok(/"os-unsupported"/.test(page), "the Agent Hub page knows the state");
  ok(/OS not covered/.test(page), "…and labels it");
  ok(/r\.assessmentReason \?\? a\.hint/.test(page), "…showing the server's reason when there is one");
  ok(/osUnsupported/.test(page), "…and the fleet strip surfaces the count");
  const scanner = readFileSync(join(ROOT, "server/vulnScanner.ts"), "utf8");
  ok(/export function osvCoverage/.test(scanner), "osvCoverage is exported for the hub and the gate");
  ok(/osvCoverage\(input\.operatingSystem\)/.test(scanner), "…and the scan's skip log uses it rather than a bare OS string");
  const conf = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
  ok(/Red Hat Enterprise Linux/.test(conf) && /CentOS/.test(conf), "the reference lists which distributions are assessed");
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  ok(/npx tsx tests\/osv-distro-coverage\.test\.ts/.test(ci), "CI runs this gate");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  OSV distro coverage: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("\n✅ assessed hosts and unassessable hosts look different");
