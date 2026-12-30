/** ExSIEM — release regression test. */
/**
 * The software an administrator installs on a Windows server is matched
 * against NVD, not counted as "unrecognised".
 *
 * Before: installed software is matched by a curated name → CPE map
 * (server/nvdFeed.ts CPE_MAP), and anything outside it is only counted. A
 * Windows server's usual additions were all outside it:
 *   - "PowerShell 7-x64"                                   (microsoft:powershell)
 *   - "Microsoft ASP.NET Core 8.0.4 - Shared Framework (x64)",
 *     "… Hosting Bundle"                                   (microsoft:asp.net_core)
 *   - "Microsoft Windows Desktop Runtime - 8.0.4 (x64)"   (filed under microsoft:.net)
 *   - "OpenSSL 3.2.1 Light (64-bit)", "Win64 OpenSSL v3.2.1" (openssl:openssl;
 *     the single-word "openssl" key is exact-match only)
 *   - "VMware Tools"                                      (vmware:tools)
 *   - "Apache HTTP Server 2.4.58"                         (apache:http_server)
 * so an IIS box with an unpatched ASP.NET Core runtime, or any VMware guest
 * with old Tools, showed nothing for them.
 *
 * Proven here: each display name reaches its CPE; neighbours that are NOT the
 * product stay out (the .NET Framework, the Python launcher rule); and one
 * end-to-end match each against a stand-in NVD answer, at a vulnerable and a
 * fixed version, using the four-part DisplayVersion Windows reports.
 * Not exercised: NVD itself (services.nvd.nist.gov is not reachable from
 * where this was written). The vendor:product names are NVD's as published.
 *
 * Run: npx tsx tests/windows-server-software-is-matched-against-nvd.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
delete process.env.EXSIEM_OFFLINE;
delete process.env.NVD_MATCHING_ENABLED;
delete process.env.NVD_API_KEY;
process.env.NVD_STORE_ENABLED = "false";

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { clearNvdCache, cpeFor, matchInstalledSoftware, type NvdFetchLike } from "../server/nvdFeed";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n1. each display name reaches its CPE");
const CASES: Array<[string, string]> = [
  ["PowerShell 7-x64", "microsoft:powershell"],
  ["PowerShell 7.4.1.0-x64", "microsoft:powershell"],
  ["Microsoft ASP.NET Core 8.0.4 - Shared Framework (x64)", "microsoft:asp.net_core"],
  ["Microsoft ASP.NET Core 8.0.4 Hosting Bundle", "microsoft:asp.net_core"],
  ["Microsoft Windows Desktop Runtime - 8.0.4 (x64)", "microsoft:.net"],
  ["OpenSSL 3.2.1 Light (64-bit)", "openssl:openssl"],
  ["Win64 OpenSSL v3.2.1 Light", "openssl:openssl"],
  ["Win64 OpenSSL v3.2.1", "openssl:openssl"],
  ["Win32 OpenSSL v1.1.1w Light", "openssl:openssl"],
  ["VMware Tools", "vmware:tools"],
  ["Apache HTTP Server 2.4.58", "apache:http_server"],
];
for (const [name, want] of CASES) {
  const c = cpeFor(name);
  ok(c && `${c.vendor}:${c.product}` === want, `${name} → ${want} (${c ? `${c.vendor}:${c.product}` : "unrecognised"})`);
}
console.log("\n2. what is not the product stays out");
ok(cpeFor("Microsoft .NET Framework 4.8.1") === null, "the .NET Framework (serviced by Windows Update) is not .NET");
ok(cpeFor("Microsoft ASP.NET Core 8.0.4 Targeting Pack") === null, "an ASP.NET Core targeting pack is a build component, not the runtime");
ok(cpeFor("Python Launcher") === null, "single-word keys stay exact: the Python launcher is not Python, and nothing named 'powershell …' becomes PowerShell by prefix");
ok(cpeFor("PowerShell Universal") === null, "…so a different product starting with the word is not PowerShell");
ok(cpeFor("VMware Workstation") === null, "VMware Workstation is not VMware Tools");

console.log("\n3. matched end to end, at the version Windows reports");
{
  const doc = (vendor: string, product: string, id: string, endEx: string) => ({
    vulnerabilities: [{ cve: {
      id, descriptions: [{ lang: "en", value: `${id}` }],
      metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.1, vectorString: "CVSS:3.1/AV:N" } }] },
      configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: `cpe:2.3:a:${vendor}:${product}:*:*:*:*:*:*:*:*`, versionStartIncluding: endEx.replace(/\.\d+$/, ".0"), versionEndExcluding: endEx }] }] }],
    } }],
  });
  const answers: Record<string, any> = {
    "microsoft:asp.net_core": doc("microsoft", "asp.net_core", "CVE-2099-0001", "8.0.4"),
    "vmware:tools": doc("vmware", "tools", "CVE-2099-0002", "12.3.5"),
    "microsoft:powershell": doc("microsoft", "powershell", "CVE-2099-0003", "7.4.2"),
    "openssl:openssl": doc("openssl", "openssl", "CVE-2099-0004", "3.2.2"),
  };
  const asked: string[] = [];
  const fetchFn: NvdFetchLike = async (url: string) => {
    const m = /virtualMatchString=cpe(?::|%3A)2\.3(?::|%3A)a(?::|%3A)([^:%]+)(?::|%3A)([^:%&]+)/i.exec(decodeURIComponent(url));
    const key = m ? `${m[1]}:${m[2]}` : "";
    asked.push(key);
    return { ok: true, status: 200, json: async () => answers[key] ?? { vulnerabilities: [] } } as any;
  };
  clearNvdCache();
  const old = await matchInstalledSoftware([
    { name: "Microsoft ASP.NET Core 8.0.3 - Shared Framework (x64)", version: "8.0.3.24095" },
    { name: "VMware Tools", version: "12.3.0.22234872" },
    { name: "PowerShell 7-x64", version: "7.4.1.0" },
    { name: "OpenSSL 3.2.1 Light (64-bit)", version: "3.2.1" },
  ], fetchFn, { now: () => 1_000_000, sleep: async () => {} });
  const ids = old.matches.map((m: any) => m.cveId).sort();
  ok(ids.join(",") === "CVE-2099-0001,CVE-2099-0002,CVE-2099-0003,CVE-2099-0004", `an old ASP.NET Core, VMware Tools, PowerShell 7 and OpenSSL each match their CVE (${ids.join(", ")})`);
  ok(old.unrecognised === 0 && old.recognised === 4, `none of them is counted as unrecognised (${old.recognised} recognised, ${old.unrecognised} unrecognised)`);
  clearNvdCache();
  const fixed = await matchInstalledSoftware([
    { name: "Microsoft ASP.NET Core 8.0.4 - Shared Framework (x64)", version: "8.0.4.24163" },
    { name: "VMware Tools", version: "12.3.5.22544099" },
    { name: "PowerShell 7-x64", version: "7.4.2.0" },
    { name: "OpenSSL 3.2.2 Light (64-bit)", version: "3.2.2" },
  ], fetchFn, { now: () => 2_000_000, sleep: async () => {} });
  ok(fixed.matches.length === 0, `at the fixed versions (four-part DisplayVersions included) nothing matches (${fixed.matches.map((m: any) => m.cveId).join(", ")})`);
}

console.log("\n4. docs");
{
  const readme = readFileSync(join(ROOT, "README.md"), "utf8").replace(/\s+/g, " ");
  ok(/PowerShell 7, ASP\.NET Core/.test(readme) && /VMware Tools/.test(readme), "README's installed-software entry names what a Windows server now has matched");
}

console.log(`\n${failed ? "✗" : "✓"} windows-server-software-is-matched-against-nvd: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
