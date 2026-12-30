/** ExSIEM — release regression test. */
/**
 * A Windows PC or server whose Windows Update search cannot help is still
 * assessed for the security updates it lacks, from its own build.
 *
 * Before: missing-update findings came ONLY from the Windows Update Agent's
 * search on the host.
 *   - A server on WSUS whose newer updates were not approved was offered
 *     nothing, so the search reported nothing pending and every earlier
 *     finding was resolved, though its build showed it months behind.
 *   - A host whose search failed (WSUS unreachable, no internet, a search over
 *     its 90-second limit) reported pendingAvailable:false, and the server
 *     assessed nothing at all; the agent's own log said "0 pending updates".
 *   - The search ran through cmd.exe (a timeout killed cmd, not PowerShell),
 *     printed localised titles in the OEM code page, offered drivers and
 *     Defender's several-times-a-day definition updates as "missing", and
 *     never asked Microsoft Update, so SQL Server / Office MSI / Exchange
 *     updates were never offered.
 *   - Under EXSIEM_OFFLINE=true, an internal MSRC mirror (MSRC_CVRF_BASE_URL)
 *     was ignored, so an air-gapped fleet's updates carried no CVEs.
 *
 * Now:
 *   1. the server raises one WIN-OS-BEHIND finding for a build lacking fixes
 *      no pending update carries, whatever the search said, and resolves it
 *      only on evidence (a complete MSRC read showing the host current, or a
 *      pending cumulative update carrying those CVEs);
 *   2. a failed search leaves pending-update findings as they were;
 *   3. the agent's search script and its parser (Microsoft Update, WSUS named,
 *      software only, definition updates out, UTF-8, the HRESULT on failure);
 *   4. the agent runs the search without blocking its event loop;
 *   5. EXSIEM_OFFLINE with a mirror reads the mirror;
 *   6. docs.
 * Not exercised here: a real Windows Update Agent, WSUS or MSRC. On Windows CI
 * the search script is parsed by Windows PowerShell; tests/windows-agent-end-
 * to-end.test.ts checks what a real Windows runner reports.
 *
 * Run: npx tsx tests/a-windows-server-on-wsus-is-assessed-from-its-build.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
delete process.env.EXSIEM_OFFLINE;
delete process.env.MSRC_LOOKBACK_MONTHS;
delete process.env.MSRC_CVRF_BASE_URL;

import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync, mkdtempSync, writeFileSync, chmodSync, rmSync } from "fs";
import { tmpdir } from "os";
import { spawnSync } from "child_process";
import { createRequire } from "module";
import { clearMsrcCache, lookupKbs, type MsrcFetchLike } from "../server/msrcFeed";
import { runWindowsUpdateScan, OS_BEHIND_ID, type VulnFindingStore } from "../server/vulnScanner";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const require = createRequire(import.meta.url);
const inv = require(join(ROOT, "agent/exsiem-inventory.js"));

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const same = (a: readonly string[], b: readonly string[]) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

// ── MSRC fixtures: Windows Server 2022 (build 20348), the CVE ids this file's own ──
const S2022 = "11923", S2022_CORE = "11924", W11 = "12242";
const TREE = { FullProductName: [
  { ProductID: S2022, Value: "Windows Server 2022" },
  { ProductID: S2022_CORE, Value: "Windows Server 2022 (Server Core installation)" },
  { ProductID: W11, Value: "Windows 11 Version 23H2 for x64-based Systems" },
] };
function vuln(cve: string, score: number, sev: string, kb: string, ids: string[], build: string) {
  return {
    CVE: cve, Title: { Value: `Windows component ${cve}` },
    CVSSScoreSets: [{ BaseScore: score, ProductID: ids }],
    Threats: [{ Type: 3, Description: { Value: sev }, ProductID: ids }],
    Remediations: [{ Description: { Value: kb }, ProductID: ids, Type: 2, SubType: "Security Update", FixedBuild: build }],
  };
}
const doc = (vulns: any[]) => ({ DocumentTitle: { Value: "Security Updates" }, ProductTree: TREE, Vulnerability: vulns });
const MONTHS: Record<string, any> = {
  "2024-Jun": doc([vuln("CVE-2024-80601", 6.5, "Important", "5039227", [S2022, S2022_CORE], "10.0.20348.2527")]),
  "2024-Jul": doc([vuln("CVE-2024-80701", 9.8, "Critical", "5040437", [S2022, S2022_CORE], "10.0.20348.2582")]),
  "2024-Aug": doc([vuln("CVE-2024-80801", 7.8, "Important", "5041160", [S2022, S2022_CORE], "10.0.20348.2655")]),
  "2024-Sep": doc([vuln("CVE-2024-80901", 8.1, "Important", "5042881", [S2022, S2022_CORE], "10.0.20348.2700"),
                   vuln("CVE-2024-80902", 7.0, "Important", "5043076", [W11], "10.0.22631.4169")]),   // a laptop's, not the server's
  "2024-Oct": doc([vuln("CVE-2024-81001", 7.5, "Important", "5044281", [S2022, S2022_CORE], "10.0.20348.2762")]),
};
function feed(months: Record<string, any>, opts: { throwOn?: string[] } = {}) {
  const calls: string[] = [];
  const fetchFn: MsrcFetchLike = async (url) => {
    const m = url.split("/").pop()!;
    calls.push(url);
    if (opts.throwOn?.includes(m)) throw new Error(`ECONNRESET ${m}`);
    return m in months ? { ok: true, status: 200, json: async () => months[m] } : { ok: false, status: 404, json: async () => ({}) };
  };
  return { fetchFn, calls };
}
const NOV_5 = new Date("2024-11-05T12:00:00Z");   // window: Nov (unpublished), Oct … Jun
const server = (ubr: number) => ({ build: `10.0.20348.${ubr}`, installationType: "Server", productName: "Windows Server 2022 Datacenter", architecture: "AMD64", displayVersion: "21H2" });
function makeStore() {
  const rows: any[] = [];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(t, f: any = {}) { return rows.filter((r) => r.tenantId === t && r.hostname === f.hostname && (!f.status || r.status === f.status) && (!f.source || r.source === f.source)) as any; },
    async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
  };
  return { store, rows };
}
const scan = (store: VulnFindingStore, patches: any, fetchFn: MsrcFetchLike) =>
  runWindowsUpdateScan({ tenantId: "t", hostname: "dc01", agentId: "a1", operatingSystem: "Windows_NT 10.0.20348", patches }, store, { msrcFetch: fetchFn, now: NOV_5 });
const behind = (rows: any[]) => rows.find((r) => r.vulnId === OS_BEHIND_ID);
const CU_OCT = { kb: "KB5044281", title: "2024-10 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5044281)", severity: "Critical", classification: "Security Updates" };

// ───────────────────────── 1. the build is assessed on its own
console.log("\n1. a server whose Windows Update search cannot help is assessed from its build");
{
  clearMsrcCache();
  const { store, rows } = makeStore();
  // A server on WSUS: the search completes, nothing is approved, nothing pending.
  rows.push({ id: "old", tenantId: "t", hostname: "dc01", source: "windows-update", vulnId: "KB5039227", status: "active", cveIds: [] });
  const n = await scan(store, { pendingAvailable: true, pending: [], windowsBuild: server(2500), updateService: "wsus", wsusServer: "http://wsus.corp:8530" }, feed(MONTHS).fetchFn);
  const b = behind(rows);
  ok(b?.status === "active", `on WSUS with nothing approved, a server at 20348.2500 has a ${OS_BEHIND_ID} finding (${b?.status ?? "none"})`);
  ok(same(b?.cveIds ?? [], ["CVE-2024-80601", "CVE-2024-80701", "CVE-2024-80801", "CVE-2024-80901", "CVE-2024-81001"]), `…carrying every CVE fixed in a newer build for its product (${(b?.cveIds ?? []).join(", ")})`);
  ok(!(b?.cveIds ?? []).includes("CVE-2024-80902"), "…and none of another product's");
  ok(b?.fixedIn === "KB5044281" && b?.packageVersion === "10.0.20348.2500", `…its fix is the newest cumulative update, its version the host's build (${b?.fixedIn}, ${b?.packageVersion})`);
  ok(b?.severity === "critical" && b?.cvssScore === 9.8, `…rated by the worst of them (${b?.severity}, ${b?.cvssScore})`);
  ok(/WSUS/.test(b?.summary ?? "") && /20348\.2500/.test(b?.summary ?? ""), `…and the summary says why nothing was offered (${b?.summary})`);
  ok(rows.find((r) => r.id === "old")?.status === "resolved", "a pending update the completed search no longer offers is resolved, as before");
  ok(n === 1, `the scan reports one active finding (${n})`);

  // Next day the search fails: nothing pending is trusted, but the build still is.
  rows.push({ id: "kb", tenantId: "t", hostname: "dc01", source: "windows-update", vulnId: "KB5099999", status: "active", cveIds: [] });
  await scan(store, { pendingAvailable: false, searchError: "0x8024401C WSUS timed out", windowsBuild: server(2500) }, feed(MONTHS).fetchFn);
  ok(behind(rows)?.status === "active" && /could not be searched/.test(behind(rows)?.summary ?? ""), "a failed search: the build finding stays, saying the search could not run");
  ok(rows.find((r) => r.id === "kb")?.status === "active", "…and a pending-update finding is NOT resolved by a search that did not run");
  ok(rows.filter((r) => r.vulnId === OS_BEHIND_ID).length === 1, "one finding per host, updated in place");

  // Windows Update now offers October's cumulative update: the CVEs move onto it.
  await scan(store, { pendingAvailable: true, pending: [CU_OCT], windowsBuild: server(2500) }, feed(MONTHS).fetchFn);
  const cu = rows.find((r) => r.vulnId === "KB5044281");
  ok(cu?.status === "active" && (cu?.cveIds ?? []).includes("CVE-2024-80701"), "once a pending cumulative update carries the fixes, it holds the CVEs");
  ok(behind(rows)?.status === "resolved", `…and ${OS_BEHIND_ID} is resolved (never both)`);

  // Patched to October's build, nothing pending: nothing remains.
  await scan(store, { pendingAvailable: true, pending: [], windowsBuild: server(2762) }, feed(MONTHS).fetchFn);
  ok(rows.filter((r) => r.status === "active").length === 0,
    `a server at the newest build has no active finding (${rows.filter((r) => r.status === "active").map((r) => r.vulnId).join(", ")})`);
}
{
  clearMsrcCache();
  const { store, rows } = makeStore();
  await scan(store, { pendingAvailable: false, windowsBuild: server(2500) }, feed(MONTHS).fetchFn);
  ok(behind(rows)?.status === "active", "a host whose search never once completed is still assessed from its build");
  clearMsrcCache();
  // MSRC unreachable for a month: the list cannot be recomputed, nothing is resolved.
  await scan(store, { pendingAvailable: false, windowsBuild: server(2762) }, feed(MONTHS, { throwOn: ["2024-Aug"] }).fetchFn);
  ok(behind(rows)?.status === "active", "a scan that could not read every MSRC month does not resolve the finding, even at a newer build");
  clearMsrcCache();
  await scan(store, { pendingAvailable: false, windowsBuild: null }, feed(MONTHS).fetchFn);
  ok(behind(rows)?.status === "active", "no build this time and no search: nothing is touched");
  clearMsrcCache();
  await scan(store, { pendingAvailable: false, windowsBuild: server(2762) }, feed(MONTHS).fetchFn);
  ok(behind(rows)?.status === "resolved", "a complete read at the newest build resolves it");
}
{
  clearMsrcCache();
  const { store, rows } = makeStore();
  const n = await scan(store, { pendingAvailable: false }, feed(MONTHS).fetchFn);
  ok(n === 0 && rows.length === 0, "no search and no build: no finding, as before");
  await runWindowsUpdateScan({ tenantId: "t", hostname: "web01", operatingSystem: "Ubuntu 22.04", patches: { pendingAvailable: false, windowsBuild: server(2500) } as any }, store, { msrcFetch: feed(MONTHS).fetchFn, now: NOV_5 });
  ok(rows.length === 0, "a host that is not Windows is never assessed as one");
}

// ───────────────────────── 2. the agent's search script and parser
console.log("\n2. the Windows Update search");
{
  const s: string = inv.WINDOWS_UPDATE_SEARCH_SCRIPT;
  ok(/Search\("IsInstalled=0 and IsHidden=0 and Type='Software'"\)/.test(s), "software updates only — drivers are not vulnerabilities");
  ok(/e0789628-ce08-4437-be74-2495b842f43b/.test(s) && !/'Definition Updates'/.test(s), "Defender definition updates are left out by classification id, not by a localised name");
  ok(/7971f918-a847-4430-9279-4a52d1efe18d/.test(s) && /ServerSelection = 3/.test(s), "Microsoft Update is asked when it is registered (SQL Server, Office MSI, Exchange)");
  ok(/WUServer/.test(s) && /UseWUServer -eq 1/.test(s) && /\$service = 'wsus'/.test(s), "a WSUS server named by policy is reported");
  ok(/UTF8Encoding/.test(s) && /ConvertTo-Json/.test(s) && /HResult/.test(s), "UTF-8 output, JSON, and the HRESULT on failure");
  ok(!/\$\{|`\$/.test(s), "the script is a constant (no data spliced into it)");
  const encLen = ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", inv.encodePowerShell(s)].join(" ").length;
  ok(encLen < 32000, `it fits a Windows command line (${encLen} of 32767)`);
  const invSrc = read("agent/exsiem-inventory.js");
  const collect = invSrc.slice(invSrc.indexOf("function collectWindowsPatchStatus("), invSrc.indexOf("function collectPatchStatus("));
  ok(!/safeExec\(`powershell[^`]*Microsoft\.Update/.test(collect) && /runProgram\(\s*"powershell\.exe"/.test(collect), "the search runs PowerShell directly, never behind cmd.exe");

  const p = inv.parseWindowsUpdateSearch;
  const one = p({ complete: true, out: '\uFEFF{"available":true,"service":"microsoft-update","rebootRequired":true,"lastInstalled":"2024-10-09T03:00:00.0000000Z","updates":{"kb":"5044281","title":"2024-10 Cumulative Update für Server (KB5044281)","severity":"Critical","classification":"Sicherheitsupdates","released":"2024-10-08"}}\r\n' });
  ok(one.pendingAvailable && one.pending.length === 1 && one.pending[0].kb === "KB5044281" && /für/.test(one.pending[0].title) && one.pending[0].released === "2024-10-08",
    "one update (PowerShell prints an object, not a list), a BOM, a localised title: read whole");
  ok(one.service === "microsoft-update" && one.rebootRequired === true && /^2024-10-09/.test(one.lastInstalled), "…with the service, a pending reboot and the last install");
  const wsus = p({ complete: true, out: '{"available":false,"wsus":"http://wsus.corp:8530","service":"wsus","error":"0x8024401C The request timed out"}' });
  ok(!wsus.pendingAvailable && wsus.pending.length === 0 && wsus.searchError === "0x8024401C The request timed out" && wsus.wsus === "http://wsus.corp:8530",
    "a failed search: not available, with the HRESULT and the WSUS server");
  ok(!p({ complete: false, out: '{"available":true,"updates":[]}' }).pendingAvailable, "a search cut off at its limit is not a completed search, even if what it printed parses");
  ok(!p({ complete: true, out: "" }).pendingAvailable && !p({ complete: true, out: "garbage" }).pendingAvailable, "no output, or output that does not parse: not available");
  ok(p({ complete: true, out: '{"available":true,"updates":[]}' }).pendingAvailable === true, "a completed search with nothing pending IS a result");
  ok(p({ complete: true, out: '{"available":true,"service":"<x>","updates":[]}' }).service === null, "an unknown service name is dropped");

  if (process.platform === "win32") {
    const parse = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
      "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($env:EXSIEM_GATE_SCRIPT, [ref]$null, [ref]$e); if ($e.Count) { $e | % { $_.Message }; exit 1 }"],
      { encoding: "utf8", env: { ...process.env, EXSIEM_GATE_SCRIPT: s } });
    ok(parse.status === 0, `the search script parses under Windows PowerShell${parse.status ? `: ${(parse.stdout + parse.stderr).trim().slice(0, 200)}` : ""}`);
  }
}

// ───────────────────────── 3. the search does not block the agent
console.log("\n3. the agent runs the search without blocking");
if (process.platform === "win32") {
  ok(true, "(the stand-in powershell is a POSIX script; this part runs on Linux and macOS CI)");
} else {
  const fakeBin = mkdtempSync(join(tmpdir(), "exsiem-fake-wua-"));
  const realPath = process.env.PATH;
  try {
    const searchEnc = inv.encodePowerShell(inv.WINDOWS_UPDATE_SEARCH_SCRIPT);
    const buildEnc = inv.encodePowerShell(inv.WINDOWS_BUILD_SCRIPT);
    writeFileSync(join(fakeBin, "search.enc"), searchEnc);
    writeFileSync(join(fakeBin, "build.enc"), buildEnc);
    const script = `#!/bin/sh
for a in "$@"; do last="$a"; done
if [ "$last" = "$(cat '${join(fakeBin, "search.enc")}')" ]; then
  sleep "\${FAKE_SEARCH_SECS:-1}"
  printf '{"available":true,"service":"wsus","wsus":"http://wsus:8530","updates":[]}\\r\\n'
elif [ "$last" = "$(cat '${join(fakeBin, "build.enc")}')" ]; then
  printf '{"major":10,"minor":0,"build":"20348","ubr":2500,"installationType":"Server","productName":"Windows Server 2022 Datacenter","architecture":"AMD64"}\\r\\n'
else
  printf 'KB5039227\\r\\n'
fi
`;
    for (const n of ["powershell", "powershell.exe"]) { writeFileSync(join(fakeBin, n), script); chmodSync(join(fakeBin, n), 0o755); }
    process.env.PATH = `${fakeBin}:${realPath}`;
    process.env.FAKE_SEARCH_SECS = "1";
    let ticks = 0;
    const timer = setInterval(() => { ticks++; }, 50);
    const p = await inv.collectWindowsPatchStatusAsync();
    clearInterval(timer);
    ok(ticks >= 10, `the event loop kept turning through a one-second search (${ticks} ticks)`);
    ok(p.pendingAvailable === true && p.pending.length === 0 && p.updateService === "wsus" && p.wsusServer === "http://wsus:8530", "the result: searched, nothing pending, on WSUS");
    ok(p.windowsBuild?.build === "10.0.20348.2500" && p.installedKbs.includes("KB5039227"), `…with the build and the installed KBs (${p.windowsBuild?.build})`);
    clearMsrcCache();
    const { store, rows } = makeStore();
    await scan(store, p, feed(MONTHS).fetchFn);
    ok(behind(rows)?.status === "active", "what the agent sends is what the server assesses: the WSUS server behind has its finding");
    process.env.FAKE_SEARCH_SECS = "5";
    const t0 = Date.now();
    const cut = await inv.collectWindowsPatchStatusAsync({ searchTimeoutMs: 500 });
    ok(!cut.pendingAvailable && /time limit/.test(cut.searchError ?? "") && Date.now() - t0 < 4500, `a search past its limit is stopped and reported as not searched (${cut.searchError})`);
  } finally {
    process.env.PATH = realPath;
    delete process.env.FAKE_SEARCH_SECS;
    rmSync(fakeBin, { recursive: true, force: true });
  }
}
{
  const agentSrc = read("agent/exsiem-agent.js");
  const fn = agentSrc.slice(agentSrc.indexOf("async function scanInventory()"), agentSrc.indexOf("await sendWithRetry(`${config.url}/api/agents/inventory`"));
  ok(/await inventory\.collectInventoryAsync\(\)/.test(fn), "the agent's inventory awaits collectInventoryAsync()");
  ok(/Windows Update not searched/.test(fn) && /updateSearchError/.test(fn), "a search that did not run is logged as such, never as \"0 pending updates\"");
}

// ───────────────────────── 4. an internal MSRC mirror works offline
console.log("\n4. EXSIEM_OFFLINE with an internal MSRC mirror");
try {
  process.env.EXSIEM_OFFLINE = "true";
  clearMsrcCache();
  const off = feed(MONTHS);
  await lookupKbs(["KB5044281"], off.fetchFn, NOV_5);
  ok(off.calls.length === 0, "offline with no mirror: no request at all, as before");
  process.env.MSRC_CVRF_BASE_URL = "https://msrc-mirror.corp.example/cvrf/v3.0";
  clearMsrcCache();
  const mirror = feed(MONTHS);
  const got = await lookupKbs(["KB5044281"], mirror.fetchFn, NOV_5);
  ok(mirror.calls.length > 0 && mirror.calls.every((u) => u.startsWith("https://msrc-mirror.corp.example/")), `offline with a mirror: the mirror is read (${mirror.calls[0]})`);
  ok(got.get("KB5044281")?.cveIds.includes("CVE-2024-81001"), "…and updates map to CVEs from it");
} finally {
  delete process.env.EXSIEM_OFFLINE;
  delete process.env.MSRC_CVRF_BASE_URL;
}

// ───────────────────────── 5. docs
console.log("\n5. docs");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(new RegExp(OS_BEHIND_ID).test(flat("agent/README.md")) && /WSUS/.test(flat("agent/README.md")), `agent/README.md describes ${OS_BEHIND_ID} and WSUS`);
  ok(/WSUS/.test(flat("README.md")) && /build/.test(flat("README.md")), "README says a server on WSUS is assessed from its build");
  ok(/MSRC_CVRF_BASE_URL[^|]*\|[^|]*\|[^|]*EXSIEM_OFFLINE=true[^|]*mirror/.test(flat("docs/CONFIGURATION.md")), "docs/CONFIGURATION.md says EXSIEM_OFFLINE still reads a configured mirror");
}

console.log(`\n${failed ? "✗" : "✓"} a-windows-server-on-wsus-is-assessed-from-its-build: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
