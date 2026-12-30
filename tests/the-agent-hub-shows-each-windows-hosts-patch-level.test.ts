/** ExSIEM — release regression test. */
/**
 * The Agent Hub shows each Windows host's patch level, and says when Windows
 * Update could not be searched.
 *
 * Before: a Windows agent reported its full build, its installed KBs and the
 * result of its Windows Update search, and none of it was shown anywhere — no
 * screen read installedKbs or windowsBuild, and a host whose search failed
 * looked exactly like one with nothing pending. The Vulnerabilities page also
 * had no filter for installed-software (NVD) findings: ?source=nvd silently
 * became "All".
 *
 * Now:
 *   1. windowsPatchFacts (server/windowsPatchFacts.ts) reads the facts out of
 *      what storage selected, and drops anything malformed;
 *   2. assembleAgentVulnerabilityStatus carries them on each row;
 *   3. storage selects them from metadata.patches;
 *   4. the Agent Hub draws a line per Windows host — build, server, KBs,
 *      pending via WSUS / Microsoft Update, or "Windows Update not searched"
 *      with the reason — and the Vulnerabilities page has an NVD filter.
 * Not exercised here: the query against a live Postgres, and the page in a
 * browser.
 *
 * Run: npx tsx tests/the-agent-hub-shows-each-windows-hosts-patch-level.test.ts
 */
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { windowsPatchFacts } from "../server/windowsPatchFacts";
import { assembleAgentVulnerabilityStatus, type HostInventorySummary } from "../server/agentHubStatus";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n1. windowsPatchFacts");
{
  const f = windowsPatchFacts({
    winBuild: "10.0.20348.2500", winProduct: "Windows Server 2022 Datacenter", winInstallType: "Server",
    winService: "wsus", winWsus: "http://wsus.corp:8530", winSearchError: null, winReboot: true, winLastInstalled: "2024-10-09T03:00:00Z", winKbs: 14,
  });
  ok(f?.build === "10.0.20348.2500" && f?.installationType === "Server" && f?.updateService === "wsus" && f?.wsusServer === "http://wsus.corp:8530",
    `a server on WSUS: build, type, service, server (${JSON.stringify(f)})`);
  ok(f?.rebootRequired === true && f?.installedKbs === 14 && f?.lastInstalled === "2024-10-09T03:00:00Z", "…a pending reboot, the KB count, the last install");
  const failedSearch = windowsPatchFacts({ winBuild: "10.0.22631.4317", winSearchError: "0x8024401C The request timed out", winKbs: "3" });
  ok(failedSearch?.searchError === "0x8024401C The request timed out" && failedSearch?.installedKbs === 3, "a failed search keeps its reason");
  ok(windowsPatchFacts({ winService: "<script>", winBuild: "10.0.1.1" })?.updateService === null, "an unknown update service is dropped");
  ok(windowsPatchFacts({ winReboot: "yes", winBuild: "10.0.1.1" })?.rebootRequired === null, "a reboot flag that is not a boolean is unknown, not true");
  ok(windowsPatchFacts({}) === null && windowsPatchFacts({ winKbs: 0, winReboot: null }) === null, "a host with no Windows facts (Linux, an older agent) has none");
  ok((windowsPatchFacts({ winBuild: "1".repeat(500) })?.build ?? "").length <= 40, "every field is bounded");
}

console.log("\n2. each Agent Hub row carries them");
{
  const NOW = new Date("2024-11-05T12:00:00Z");
  const agents = [
    { id: "w", name: "dc01", hostname: "dc01", operatingSystem: "Windows_NT 10.0.20348", agentVersion: "1", status: "online", healthStatus: "healthy", lastHeartbeatAt: NOW, lastSeen: NOW, groupId: null },
    { id: "l", name: "web01", hostname: "web01", operatingSystem: "Ubuntu 22.04.3 LTS 6.5", agentVersion: "1", status: "online", healthStatus: "healthy", lastHeartbeatAt: NOW, lastSeen: NOW, groupId: null },
  ];
  const windows = windowsPatchFacts({ winBuild: "10.0.20348.2500", winInstallType: "Server", winSearchError: "0x80072EE2 no network", winKbs: 9 });
  const inventoryByHost: HostInventorySummary[] = [
    { hostname: "dc01", assetId: "a1", collectedAt: NOW, packages: 40, dependencies: 0, pendingUpdates: 0, pendingAvailable: false, packagesComplete: true, windows },
    { hostname: "web01", assetId: "a2", collectedAt: NOW, packages: 900, dependencies: 0, pendingUpdates: 0, pendingAvailable: null, packagesComplete: true },
  ];
  const out = assembleAgentVulnerabilityStatus({ agents, inventoryEnabled: new Map([["w", true], ["l", true]]), inventoryByHost, findingsByHost: [], now: NOW, staleAfterSecs: 300, totalAgents: 2 });
  const w = out.agents.find((r: any) => r.id === "w") as any;
  const l = out.agents.find((r: any) => r.id === "l") as any;
  ok(w?.inventory?.windows?.build === "10.0.20348.2500" && /0x80072EE2/.test(w?.inventory?.windows?.searchError ?? ""), "the Windows row carries its build and why its search failed");
  ok(l?.inventory && l.inventory.windows === null, "a Linux row carries none");
}

console.log("\n3. storage reads them from metadata.patches");
{
  const storage = read("server/storage.ts");
  const fn = storage.slice(storage.indexOf("async getNetworkAssetInventoryByHostnames("), storage.indexOf("async createVulnerabilityFinding("));
  const cols = read("server/windowsPatchFacts.ts");
  for (const [col, path] of [["winBuild", "->'windowsBuild'->>'build'"], ["winService", "->>'updateService'"], ["winSearchError", "->>'searchError'"],
                             ["winReboot", "->>'rebootRequired'"], ["winKbs", "->'installedKbs'"], ["winInstallType", "->'windowsBuild'->>'installationType'"]]) {
    ok(new RegExp(`${col}: (?:sql|jsonArrayLength\\(sql)`).test(cols) && cols.includes(path), `${col} is selected from metadata->'patches'${path}`);
  }
  ok(/sql`\$\{metadata\}->'patches'`/.test(cols), "…all under metadata->'patches'");
  ok(/\.\.\.windowsPatchColumns\(na\.metadata\)/.test(fn) && /windows: windowsPatchFacts\(r\)/.test(fn), "storage selects those columns and turns them into the row's facts");
  ok(!/from "\.\/agentHubStatus"/.test(storage.split("\n").filter((l) => l.startsWith("import ")).join("\n")), "storage imports the small helper, not the hub module (which pulls in the scanner)");
}

console.log("\n4. the screens");
{
  const hub = read("client/src/pages/agent-hub.tsx");
  ok(/function WindowsPatchLine\(/.test(hub) && /<WindowsPatchLine w=\{r\.inventory\.windows\}/.test(hub), "the Agent Hub draws a Windows patch line for each Windows host");
  const line = hub.slice(hub.indexOf("function WindowsPatchLine("), hub.indexOf("export default function"));
  ok(/Windows Update not searched/.test(line) && /w\.searchError/.test(line) && /assessed from its build/.test(line), "…saying when Windows Update could not be searched, with the reason");
  ok(/build \{w\.build\}/.test(line) && /KB\(s\) installed/.test(line) && /reboot pending/.test(line) && /WSUS/.test(hub), "…with the build, the KBs, a pending reboot, and WSUS by name");
  const vuln = read("client/src/pages/vulnerabilities.tsx");
  ok(/source: "nvd"/.test(vuln), "the Vulnerabilities page can filter installed-software (NVD) findings, so ?source=nvd is honoured");
  {
    const readme = read("README.md").replace(/\s+/g, " ");
    const hubEntry = readme.slice(readme.indexOf("**Agent Hub** —"), readme.indexOf("**Agent Hub** —") + 4000);
    ok(/Each Windows host's row shows its build/.test(hubEntry) && /Windows Update could not be searched/.test(hubEntry), "README's Agent Hub entry says a Windows host's build and update state are shown");
  }
}

console.log(`\n${failed ? "✗" : "✓"} the-agent-hub-shows-each-windows-hosts-patch-level: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
