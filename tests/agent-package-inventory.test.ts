/**
 * What the agent's package inventory sends is what the OSV matcher expects.
 *
 * The server matches OS packages against OSV.dev, and OSV keys a distribution's
 * advisories on the SOURCE package: "openssl", "glibc", "util-linux". The agent
 * reported binary names — libssl3, libc6, bsdutils — with the version as dpkg
 * or rpm printed it, and three things followed:
 *
 *   1. dpkg: 571 of the 686 packages on this repository's own build host have a
 *      source name different from their binary name, so most of an Ubuntu or
 *      Debian estate was never assessed while looking assessed. Removed-but-not-
 *      purged packages ("config-files") were reported as installed.
 *   2. rpm: the epoch was dropped. Rocky, AlmaLinux and Red Hat advisories write
 *      "1:3.0.7-24.el9", and "3.0.7-25.el9" compares as 0:3.0.7-25 < 1:3.0.7-24,
 *      so a patched host stayed vulnerable forever.
 *   3. Windows: PowerShell ends lines with CRLF, the parser split on "\n" and
 *      anchored on the quote, so a Windows host reported at most its LAST
 *      package and the NVD software scan saw an inventory of one.
 *
 * Alpine had no collector at all, although Alpine is listed as covered.
 *
 * The parsers are pure and fed recorded tool output here; the dpkg command is
 * also executed for real where dpkg-query exists (CI's runner, this build host)
 * and compared with dpkg's own answer. The rpm and apk command strings are pinned
 * as text, because neither tool exists where this runs — said plainly.
 *
 * Run:  npx tsx tests/agent-package-inventory.test.ts
 */
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const inv = createRequire(import.meta.url)(join(ROOT, "agent/exsiem-inventory.js"));

let passed = 0; let failed = 0; const failures: string[] = [];
function ok(cond: any, msg: string): void { if (cond) passed++; else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); } }
function eq(actual: any, expected: any, msg: string): void {
  ok(actual === expected, `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }
const byName = (list: any[], name: string) => list.find((p) => p.name === name);

section("1. dpkg: installed only, source package and source version beside the binary");
{
  const out = [
    "install ok installed\tbash\t5.2.21-2ubuntu4\tbash\t5.2.21-2ubuntu4",
    "install ok installed\tlibssl3\t3.0.2-0ubuntu1.10\topenssl\t3.0.2-0ubuntu1.10",
    "install ok installed\tlibc6\t2.35-0ubuntu3.6\tglibc\t2.35-0ubuntu3.6",
    "install ok installed\tbsdutils\t1:2.39.3-9ubuntu6.5\tutil-linux\t2.39.3-9ubuntu6.5",
    "install ok installed\tcpp\t4:13.2.0-7ubuntu1\tgcc-defaults\t1.214ubuntu1",
    "deinstall ok config-files\tremoved-daemon\t1.0-1\tremoved-daemon\t1.0-1",
    "install ok half-installed\tbroken\t2.0-1\tbroken\t2.0-1",
    "install ok installed\tancient-dpkg\t0.1\t\t",
    "",
  ].join("\r\n");
  const pk = inv.parseDpkgPackages(out);
  eq(pk.length, 6, "six installed packages; the removed one and the half-installed one are not on the disk");
  ok(!byName(pk, "removed-daemon"), "a package removed but not purged (config-files) is not reported — it filed findings against software that was gone");
  ok(!byName(pk, "broken"), "…nor a half-installed one");
  eq(JSON.stringify(byName(pk, "bash")), JSON.stringify({ name: "bash", version: "5.2.21-2ubuntu4" }), "a binary that IS its source carries no source field");
  eq(byName(pk, "libssl3")?.source, "openssl", "libssl3 says it was built from openssl — the name the USN is keyed on");
  eq(byName(pk, "libc6")?.source, "glibc", "libc6 from glibc");
  ok(byName(pk, "libc6") && !("sourceVersion" in byName(pk, "libc6")), "…with no sourceVersion when the source's version is the binary's");
  eq(byName(pk, "bsdutils")?.source, "util-linux", "bsdutils from util-linux");
  eq(byName(pk, "bsdutils")?.sourceVersion, "2.39.3-9ubuntu6.5", "…whose version has no epoch while the binary's does: the advisory's fixed version is written against the source's");
  eq(byName(pk, "cpp")?.sourceVersion, "1.214ubuntu1", "cpp 4:13.2.0 is built from gcc-defaults 1.214ubuntu1 — a different version entirely");
  eq(JSON.stringify(byName(pk, "ancient-dpkg")), JSON.stringify({ name: "ancient-dpkg", version: "0.1" }), "a dpkg too old for ${source:Package} (prints empty) still reports name and version");
  eq(inv.parseDpkgPackages("").length, 0, "no output, no packages");
}

section("2. rpm: the epoch and the source RPM");
{
  const out = [
    "openssl-libs\t1:3.0.7-24.el9\topenssl-3.0.7-24.el9.src.rpm",
    "openssl\t1:3.0.7-24.el9\topenssl-3.0.7-24.el9.src.rpm",
    "bash\t5.1.8-6.el9\tbash-5.1.8-6.el9.src.rpm",
    "kernel-core\t5.14.0-427.13.1.el9_4\tkernel-5.14.0-427.13.1.el9_4.src.rpm",
    "gpg-pubkey\t350d275d-6255a4d7\t(none)",
  ].join("\n");
  const pk = inv.parseRpmPackages(out);
  eq(pk.length, 5, "every line is a package");
  eq(byName(pk, "openssl-libs")?.version, "1:3.0.7-24.el9", "the epoch is part of the version, as the advisory writes it");
  eq(byName(pk, "openssl-libs")?.source, "openssl", "openssl-libs was built from the openssl source RPM");
  ok(byName(pk, "openssl") && !byName(pk, "openssl").source, "the source's own binary carries no source field");
  eq(byName(pk, "bash")?.version, "5.1.8-6.el9", "a package without an epoch has none prepended");
  eq(byName(pk, "kernel-core")?.source, "kernel", "the source name survives a release with dots and underscores");
  ok(byName(pk, "gpg-pubkey") && !byName(pk, "gpg-pubkey").source, "a pseudo-package with SOURCERPM (none) has no source");
}

section("3. apk: Alpine's installed database, keyed on the origin");
{
  const db = [
    "C:Q1abc=", "P:libssl3", "V:3.1.4-r5", "A:x86_64", "o:openssl", "",
    "C:Q2def=", "P:musl", "V:1.2.4-r2", "o:musl", "",
    "C:Q3ghi=", "P:libcrypto3", "V:3.1.4-r5", "o:openssl", "",
  ].join("\n");
  const pk = inv.parseApkInstalled(db);
  eq(pk.length, 3, "three records");
  eq(byName(pk, "libssl3")?.source, "openssl", "libssl3's origin is openssl — the aport Alpine's secdb is keyed on");
  eq(byName(pk, "libssl3")?.version, "3.1.4-r5", "…with its version");
  ok(byName(pk, "musl") && !byName(pk, "musl").source, "an origin equal to the name is not repeated");
}

section("4. Windows: Get-Package CSV with the CRLF PowerShell writes");
{
  const out = "\"Name\",\"Version\"\r\n\"Google Chrome\",\"118.0.5993.88\"\r\n\"Contoso \"\"Pro\"\" Client\",\"\"\r\n\"7-Zip 23.01 (x64 edition)\",\"23.01.00.0\"\r\n";
  const pk = inv.parseGetPackageCsv(out);
  eq(pk.length, 3, "every package survives, not only the last line (the one with nothing after it)");
  eq(pk[0]?.name, "Google Chrome", "the first package is the first package");
  eq(pk[0]?.version, "118.0.5993.88", "…with its version");
  eq(pk[1]?.name, "Contoso \"Pro\" Client", "a doubled quote inside a name is unescaped");
  eq(pk[1]?.version, null, "an empty version is null, not an empty string");
  eq(inv.parseGetPackageCsv("#TYPE Selected.Microsoft.PackageManagement.Packaging.SoftwareIdentity\r\n\"Name\",\"Version\"\r\n\"A\",\"1\"\r\n").length, 1, "a #TYPE line and the header are skipped");
  eq(inv.parseGetPackageCsv("\"Name\",\"Version\"\n\"A\",\"1\"\n").length, 1, "LF output parses too");
}

section("5. the dpkg command, executed for real where dpkg-query exists");
{
  let truth: string | null;
  try {
    truth = execFileSync("dpkg-query", ["-W", "-f=${Status}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n"], { encoding: "utf8" });
  } catch {
    truth = null;
  }
  if (truth === null || process.platform !== "linux") {
    console.log("  (skipped the live dpkg read: dpkg-query is not available here — the parser sections above stand in)");
  } else {
    const expected = inv.parseDpkgPackages(truth);
    // dpkg's own entries: a host's snaps and Flatpaks are listed beside them, carrying `manager`.
    const collected = inv.collectPackages().filter((p: any) => !p.manager);
    eq(collected.length, expected.length, `collectPackages reports every installed package dpkg reports (${expected.length})`);
    ok(collected.length > 0, "…and there are some");
    const differing = expected.filter((p: any) => p.source);
    console.log(`  (${differing.length} of ${expected.length} packages here have a source name different from the binary's)`);
    ok(differing.every((p: any) => byName(collected, p.name)?.source === p.source), "…each carries the source dpkg names for it");
    ok(collected.every((p: any) => typeof p.name === "string" && p.name && (p.version === null || typeof p.version === "string")), "…and every entry has a name and a version or null");
  }
}

section("6. the command strings, and the wiring to the matcher");
{
  const src = readFileSync(join(ROOT, "agent/exsiem-inventory.js"), "utf8");
  // The JS source spells dpkg's and rpm's escapes as "\\t" and "\\n" (so the
  // shell hands the tools a literal backslash-t), hence the doubled backslashes.
  ok(src.includes("dpkg-query -W -f='${Status}\\\\t${Package}\\\\t${Version}\\\\t${source:Package}\\\\t${source:Version}\\\\n'"),
    "dpkg is asked for the status, the source package and the source version");
  ok(src.includes("rpm -qa --qf '%{NAME}\\\\t%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\\\\t%{SOURCERPM}\\\\n'"),
    "rpm is asked for the epoch (only when the package has one) and the source RPM — pinned as text: rpm is not available where this runs");
  ok(/\/lib\/apk\/db\/installed/.test(src) && /parseApkInstalled\(fs\.readFileSync\("\/lib\/apk\/db\/installed"/.test(src),
    "Alpine's installed database is read — pinned as text: apk is not available where this runs");
  ok(/const registry = parseGetPackageCsv\(reg\.out\);/.test(src) && /mergeInstalledSoftware\(parseGetPackageCsv\(run\.out\), registry, hives \? hives\.packages : \[\]\)/.test(src),
    "the Windows path goes through the CRLF-safe parser — Get-Package's list and the uninstall registry's both (the signed-out users' list is JSON, parseProfileHives)");
  ok(!/out\.trim\(\)\.split\("\\n"\)\.slice\(1\)/.test(src), "…and the old split-on-LF parser is gone");

  const scanner = readFileSync(join(ROOT, "server/vulnScanner.ts"), "utf8");
  ok(/typeof p\.source === "string" && p\.source \? p\.source : p\.name/.test(scanner), "the matcher queries the source package the agent reports");
  ok(/typeof p\.sourceVersion === "string" && p\.sourceVersion \? p\.sourceVersion/.test(scanner), "…at the source's version");
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  ok(/npx tsx tests\/agent-package-inventory\.test\.ts/.test(ci), "CI runs this gate");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Agent package inventory: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("\n✅ the inventory names what the advisories name");
