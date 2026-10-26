/** ExSIEM — release regression test. */
/**
 * python.org's Python on Windows is matched against NVD at the release it is.
 *
 * The python.org installer writes the release into its version's third field
 * as micro × 1000 + level × 10 + serial (CPython's PCbuild/python.props,
 * Field3Value; level 10 alpha, 11 beta, 12 rc, 15 final — the file's own
 * example: "3.5.2a1" is 2101), so the uninstall entry for Python 3.12.7 says
 * DisplayVersion "3.12.7150.0" (winget's Python.Python.3 lists 3.9.7150.0 and
 * 3.8.7150.0 the same way). The display-name path compared that as written:
 * 3.12.7150 sat above every "before 3.12.8" NVD writes, so a python.org Python
 * on Windows — vulnerable or not — was never matched. Found by the Store/MSIX
 * work, which decodes the Store package's own (different) scheme.
 *
 * Usage: npx tsx tests/python-org-python-on-windows-is-matched-at-its-own-release.test.ts
 */
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { pythonOrgRelease, targetFor, matchInstalledSoftware, clearNvdCache, type NvdFetchLike } from "../server/nvdFeed";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n1. the installer's version, read as its release");
{
  ok(pythonOrgRelease("3.12.7150.0") === "3.12.7" && pythonOrgRelease("3.8.10150.0") === "3.8.10" && pythonOrgRelease("3.13.150.0") === "3.13.0"
    && pythonOrgRelease("2.7.18150") === "2.7.18" && pythonOrgRelease("3.11.9150.0") === "3.11.9",
    "3.12.7150.0 is 3.12.7, 3.8.10150.0 is 3.8.10, 3.13.150.0 is 3.13.0 (a .0 release is under 1000), 2.7.18150 is 2.7.18");
  ok(pythonOrgRelease("3.13.101.0") === null && pythonOrgRelease("3.13.111.0") === null && pythonOrgRelease("3.14.121.0") === null && pythonOrgRelease("3.12.7151.0") === null
    && pythonOrgRelease("3.12.7140.0") === null,
    "an alpha (101), beta (111) or release candidate (121), a final with a serial, and a level the scheme does not have are undecided (null)");
  ok(pythonOrgRelease("3.12.7") === "3.12.7" && pythonOrgRelease("3.12.10") === "3.12.10" && pythonOrgRelease("3.12") === "3.12" && pythonOrgRelease("") === "",
    "a version that is not the encoding (a third field under 100, no third field, none) is read as written");
}

console.log("\n2. an uninstall entry as what it is matched as");
{
  const t = targetFor({ name: "Python 3.12.7 (64-bit)", version: "3.12.7150.0" });
  ok(t?.label === "Python" && t.version === "3.12.7" && t.cpes.some((c) => c.vendor === "python" && c.product === "python") && !t.unassessable,
    `"Python 3.12.7 (64-bit)" 3.12.7150.0 is python:python 3.12.7, named Python as before (${JSON.stringify(t)})`);
  const rc = targetFor({ name: "Python 3.14.0rc1 (64-bit)", version: "3.14.121.0" });
  ok(rc?.unassessable === true && rc.cpes.length === 0, "a release candidate's entry is recognised and undecided: matched to nothing, its findings stand");
  ok(targetFor({ name: "Python 3.12.7 (64-bit)", version: "" })?.version === "", "an entry without a version is versionless, as before");
  ok(targetFor({ name: "Python Launcher", version: "3.12.7150.0" }) === null, "the Python Launcher is still not Python");
}

console.log("\n3. against NVD: the vulnerable python.org Python is found, the fixed one is not");
{
  const doc = { vulnerabilities: [{ cve: { id: "CVE-2024-12254", descriptions: [{ lang: "en", value: "asyncio memory" }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5 } }] },
    configurations: [{ nodes: [{ operator: "OR", cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", versionStartIncluding: "3.12.0", versionEndExcluding: "3.12.9" }] }] }] } }] };
  const nvd: NvdFetchLike = async () => ({ ok: true, status: 200, json: async () => doc } as any);
  const scan = async (version: string) => {
    clearNvdCache();
    return matchInstalledSoftware([{ name: "Python 3.12.7 (64-bit)", version }], nvd, { platform: "windows", sleep: async () => {} });
  };
  const vulnerable = await scan("3.12.7150.0");
  ok(vulnerable.matches.length === 1 && vulnerable.matches[0].cveId === "CVE-2024-12254" && vulnerable.matches[0].installedVersion === "3.12.7" && vulnerable.matches[0].fixedIn === "3.12.9",
    `Python 3.12.7 as the installer writes it (3.12.7150.0): CVE-2024-12254, fixed in 3.12.9 — it used to be matched to nothing (${JSON.stringify(vulnerable.matches.map((m) => [m.cveId, m.installedVersion]))})`);
  const fixed = await scan("3.12.9150.0");
  ok(fixed.matches.length === 0 && fixed.unassessedProducts.length === 0, "Python 3.12.9 (3.12.9150.0): no finding, and decided");
  const rc = await scan("3.12.121.0");
  ok(rc.matches.length === 0 && rc.unassessedProducts.includes("Python"), "a release candidate: no finding, and listed as undecided, so the scan resolves none of Python's findings");
}

console.log("\n4. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/python\.org's Python on Windows at the release its installer's version encodes \(`3\.12\.7150\.0` is 3\.12\.7/.test(flat("README.md")), "README says it");
  ok(/\*\*python\.org's Python on Windows, at its release\.\*\*/.test(read("docs/CONFIGURATION.md")) && /micro × 1000 \+ level × 10 \+ serial/.test(flat("docs/CONFIGURATION.md")),
    "docs/CONFIGURATION.md's \"What each install is matched as\" explains the encoding");
  ok(/run: npx tsx tests\/python-org-python-on-windows-is-matched-at-its-own-release\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) for (const f of fails) console.log(`  - ${f}`);
process.exit(failed ? 1 : 0);
