/**
 * Windows MSI property baking (server/agentMsi.ts) — the thing that turns the
 * CI-built package into "an executable with this agent's key inside".
 *
 * The real package is built on a Windows runner and is not available here, so
 * this builds a FIXTURE MSI with wixl that declares the same three properties
 * the same way (Secure="yes", no value), then bakes into it with the exact code
 * the route uses and reads the result back with msiinfo. The Property table is
 * a plain MSI database table; nothing about it differs between the fixture and
 * the shipped package.
 *
 * Needs msitools + wixl. Without them it prints NOT VERIFIED and exits 0 on a
 * laptop, but FAILS in CI — a gate that silently passes when its tool is missing
 * is the same defect as a checksum check that passes on an empty hash.
 *
 * Standalone: npx tsx tests/agent-msi-bake.test.ts
 */

import { execFileSync } from "child_process";
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function throws(fn: () => unknown, re: RegExp, msg: string) {
  try { fn(); ok(false, `${msg} (no throw)`); }
  catch (e: any) { ok(re.test(String(e?.message)), `${msg}${re.test(String(e?.message)) ? "" : ` (got: ${e?.message})`}`); }
}
function have(tool: string): boolean {
  // Spawnable is present. msiinfo exits non-zero on --help (no subcommand), so
  // an exit-code check reported the tool missing on a host that had it — the
  // same mistake the server module made, fixed in the same commit.
  try { execFileSync(tool, ["--help"], { stdio: "ignore" }); return true; }
  catch (e: any) { return e?.code !== "ENOENT"; }
}

console.log("═══════════════════════════════════════════════════════════════");
console.log("  Windows MSI — per-agent property baking");
console.log("═══════════════════════════════════════════════════════════════");

const inCi = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
if (!have("msibuild") || !have("msiinfo") || !have("wixl")) {
  const msg = "msitools and/or wixl are not installed (apt install msitools wixl)";
  if (inCi) { console.log(`\n  ✗ FAIL: ${msg} — CI must provide them; a missing tool is a broken job, not a pass.`); process.exit(1); }
  console.log(`\n  NOT VERIFIED: ${msg}. The MSI baking path did not run.`);
  process.exit(0);
}

const { bakeMsiProperties, readMsiProperties, BAKEABLE_MSI_PROPERTIES } = await import("../server/agentMsi");

const work = mkdtempSync(join(tmpdir(), "exsiem-msi-test-"));
try {
  // ── Fixture: the same property declarations as packaging/msi/ExSIEMAgent.wxs ──
  writeFileSync(join(work, "payload.txt"), "fixture payload\n");
  writeFileSync(join(work, "fixture.wxs"), `<?xml version="1.0"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="ExSIEM Fixture" Language="1033" Version="1.0.0" Manufacturer="t" UpgradeCode="6f3a1d84-6c1e-4c1f-9a2f-6b6f2a5e4d11">
    <Package InstallerVersion="200" Compressed="yes"/>
    <Property Id="EXSIEM_URL" Secure="yes"/>
    <Property Id="EXSIEM_ENROLL_TOKEN" Secure="yes"/>
    <Property Id="EXSIEM_API_KEY" Secure="yes"/>
    <Media Id="1" Cabinet="a.cab" EmbedCab="yes"/>
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder"><Directory Id="INSTALLFOLDER" Name="Fixture">
        <Component Id="c" Guid="9b1e0c74-2f55-4f1a-8d61-1c6d6a2b7e34"><File Id="f" Source="payload.txt"/></Component>
      </Directory></Directory>
    </Directory>
    <Feature Id="Main" Level="1"><ComponentRef Id="c"/></Feature>
  </Product>
</Wix>`);
  execFileSync("wixl", ["-o", join(work, "fixture.msi"), join(work, "fixture.wxs")], { cwd: work, stdio: "ignore" });
  const src = join(work, "fixture.msi");
  const before = readMsiProperties(readFileSync(src));

  console.log("\n── fixture ──");
  ok(before.ProductName === "ExSIEM Fixture", "wixl built a real MSI with a Property table");
  ok(!("EXSIEM_URL" in before), "as shipped, EXSIEM_URL has NO row (declared Secure, no value) — the launch condition would refuse it");
  // wixl (WiX 3 dialect) does not emit SecureCustomProperties for Secure="yes";
  // WiX 5 does, so the shipped package has it and the fixture does not. That is
  // a fixture difference, not a baking property, so it is recorded rather than
  // asserted. What IS asserted below: whatever the row holds, baking leaves it
  // byte-identical.
  console.log(`  (fixture SecureCustomProperties: ${JSON.stringify(before.SecureCustomProperties ?? null)} — wixl/WiX3; the CI package carries the three names)`);

  // ── Per-agent bake: URL + key ──
  console.log("\n── per-agent bake ──");
  const baked = bakeMsiProperties(src, { EXSIEM_URL: "https://siem.example.com", EXSIEM_API_KEY: "exs_0123456789abcdef" });
  const p1 = readMsiProperties(baked);
  ok(p1.EXSIEM_URL === "https://siem.example.com", "EXSIEM_URL is baked as a Property-table default");
  ok(p1.EXSIEM_API_KEY === "exs_0123456789abcdef", "EXSIEM_API_KEY is baked");
  ok(!("EXSIEM_ENROLL_TOKEN" in p1), "a per-agent bake writes NO enrollment token (exactly one credential)");
  ok(p1.ProductName === before.ProductName && p1.ProductCode === before.ProductCode,
    "ProductName/ProductCode untouched — a baked copy is the same product, differently configured");
  ok(p1.SecureCustomProperties === before.SecureCustomProperties, "SecureCustomProperties untouched");
  ok(baked.length > 1000 && baked.subarray(0, 4).toString("hex") === "d0cf11e0", "output is still an OLE/MSI container");
  ok(readFileSync(src).equals(readFileSync(src)) && !readMsiProperties(readFileSync(src)).EXSIEM_URL,
    "the SOURCE package on disk is never modified — baking works on a private copy");

  // ── Fleet bake: URL + token ──
  console.log("\n── fleet bake ──");
  const fleet = bakeMsiProperties(src, { EXSIEM_URL: "https://siem.example.com", EXSIEM_ENROLL_TOKEN: "exse_fedcba" });
  const p2 = readMsiProperties(fleet);
  ok(p2.EXSIEM_ENROLL_TOKEN === "exse_fedcba" && !("EXSIEM_API_KEY" in p2), "a fleet bake writes the token and no per-agent key");

  // ── Re-bake replaces, never duplicates ──
  console.log("\n── re-bake ──");
  const bakedPath = join(work, "baked.msi"); writeFileSync(bakedPath, baked);
  const rebaked = readMsiProperties(bakeMsiProperties(bakedPath, { EXSIEM_URL: "https://other.example.com", EXSIEM_API_KEY: "exs_second" }));
  ok(rebaked.EXSIEM_URL === "https://other.example.com" && rebaked.EXSIEM_API_KEY === "exs_second",
    "baking an already-baked package REPLACES the values");
  const dupCheck = execFileSync("msiinfo", ["export", (() => { const p = join(work, "rb.msi"); writeFileSync(p, bakeMsiProperties(bakedPath, { EXSIEM_URL: "https://x", EXSIEM_API_KEY: "exs_x" })); return p; })(), "Property"], { encoding: "utf8" });
  ok((dupCheck.match(/^EXSIEM_URL\t/gm) ?? []).length === 1, "…and leaves exactly ONE row per property (msibuild -i overwrites the table)");

  // ── Refusals ──
  console.log("\n── refusals ──");
  throws(() => bakeMsiProperties(src, { EXSIEM_URL: "https://a\tb", EXSIEM_API_KEY: "k" } as any), /tab or newline/,
    "a tab in a value is refused (it would split the IDT row)");
  throws(() => bakeMsiProperties(src, { EXSIEM_URL: "https://a\nEXSIEM_API_KEY\tinjected", EXSIEM_API_KEY: "k" } as any), /tab or newline/,
    "a newline in a value is refused (it would smuggle a second row)");
  throws(() => bakeMsiProperties(src, { EXSIEM_URL: "", EXSIEM_API_KEY: "k" } as any), /empty/, "an empty value is refused");
  throws(() => bakeMsiProperties(src, { INSTALLFOLDER: "C:\\evil" } as any), /non-allowlisted/,
    "a property outside the allowlist is refused, even a real MSI one");
  throws(() => bakeMsiProperties(src, {} as any), /no properties/, "baking nothing is an error, not a silent copy");
  ok(JSON.stringify([...BAKEABLE_MSI_PROPERTIES].sort()) === JSON.stringify(["EXSIEM_API_KEY", "EXSIEM_ENROLL_TOKEN", "EXSIEM_URL"]),
    "the allowlist is exactly the three properties the .wxs declares");
} finally {
  rmSync(work, { recursive: true, force: true });
}

console.log("\n═══════════════════════════════════════════════════════════════");
console.log(`  MSI bake tests: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════════════════");
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("✅ A cached MSI becomes a per-agent (or per-fleet) executable with the config inside.");
