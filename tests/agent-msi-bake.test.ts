/**
 * Windows MSI property baking (server/agentMsi.ts) — the thing that turns the
 * CI-built package into "an executable with this agent's key inside".
 *
 * Two halves:
 *
 * STATIC (always runs). The property allowlist, the .wxs template, the
 * custom-action command line and packaging/msi/msi-configure.js must agree on
 * the same set of EXSIEM_* properties, and the config writer must map
 * EXSIEM_SERVER_SIGNING_KEY to agent-config.json's `serverSigningKey`. The MSI
 * was the one installer that did not carry the server's signing key, so an
 * MSI-installed agent pinned whatever key answered its first request; every
 * other installer bakes the key in. These pins read the .wxs and the writer
 * from source and need no tool.
 *
 * BAKE (needs msitools + wixl). The real package is built on a Windows runner
 * and is not available here, so this builds a FIXTURE MSI with wixl that
 * declares the same properties the same way (Secure="yes", no value), then
 * bakes into it with the exact code the route uses and reads the result back
 * with msiinfo. The Property table is a plain MSI database table; nothing
 * about it differs between the fixture and the shipped package. Without the
 * tools it prints NOT VERIFIED and exits 0 on a laptop, but FAILS in CI — a
 * gate that silently passes when its tool is missing is the same defect as a
 * checksum check that passes on an empty hash.
 *
 * Standalone: npx tsx tests/agent-msi-bake.test.ts
 */

import { execFileSync } from "child_process";
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from "fs";
import { createRequire } from "module";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const requireCjs = createRequire(import.meta.url);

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
function finish(verdict: string) {
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  MSI bake tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════════");
  if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log(verdict);
}

console.log("═══════════════════════════════════════════════════════════════");
console.log("  Windows MSI — per-agent property baking");
console.log("═══════════════════════════════════════════════════════════════");

const { bakeMsiProperties, readMsiProperties, BAKEABLE_MSI_PROPERTIES } = await import("../server/agentMsi");
const { installerSigningKey } = await import("../server/agentInstaller");
const { isEd25519PublicKeyBase64 } = await import("../server/agentSigning");

// ── Static: allowlist ⇔ .wxs ⇔ custom action ⇔ config writer ─────────────────
console.log("\n── static: the four places that must name the same properties ──");
const wxs = readFileSync(join(ROOT, "packaging/msi/ExSIEMAgent.wxs"), "utf8");
const declared = [...wxs.matchAll(/<Property Id="(EXSIEM_[A-Z_]+)"\s+Secure="yes"\s*\/>/g)].map((m) => m[1]).sort();
const allowlist = [...BAKEABLE_MSI_PROPERTIES].sort();
ok(allowlist.includes("EXSIEM_SERVER_SIGNING_KEY"), "EXSIEM_SERVER_SIGNING_KEY is a bakeable property");
ok(JSON.stringify(declared) === JSON.stringify(allowlist),
  `the allowlist is exactly the EXSIEM_* properties the .wxs declares Secure="yes" (${declared.join(", ")})`);
ok(/<Property Id="EXSIEM_SERVER_SIGNING_KEY" Secure="yes" \/>/.test(wxs),
  ".wxs: EXSIEM_SERVER_SIGNING_KEY is declared Secure=\"yes\" so it survives the elevation boundary into the deferred custom action");
ok(!/<Launch Condition="[^"]*EXSIEM_SERVER_SIGNING_KEY/.test(wxs),
  ".wxs: …and no launch condition demands it — the key is optional (an agent without one pins on first contact, as before)");
const setProp = /<SetProperty Id="WriteAgentConfig"[\s\S]*?Value="([^"]*)"/.exec(wxs)?.[1] ?? "";
ok(/--server-signing-key &quot;\[EXSIEM_SERVER_SIGNING_KEY\]&quot;/.test(setProp),
  ".wxs: the WriteAgentConfig custom action passes [EXSIEM_SERVER_SIGNING_KEY] to msi-configure.js as --server-signing-key");
for (const [prop, flag] of [["EXSIEM_URL", "--url"], ["EXSIEM_ENROLL_TOKEN", "--enroll-token"], ["EXSIEM_API_KEY", "--api-key"]]) {
  ok(new RegExp(`${flag} &quot;\\[${prop}\\]&quot;`).test(setProp), `.wxs: …beside ${flag} [${prop}] (unchanged)`);
}

const configureSrc = readFileSync(join(ROOT, "packaging/msi/msi-configure.js"), "utf8");
ok(/serverSigningKey: args\["server-signing-key"\]/.test(configureSrc),
  "msi-configure.js: main() hands --server-signing-key to buildAgentConfig as serverSigningKey");
const { buildAgentConfig } = requireCjs(join(ROOT, "packaging/msi/msi-configure.js"));
const realKey = installerSigningKey();
ok(typeof realKey === "string" && isEd25519PublicKeyBase64(realKey), "this server derives a signing key for the installer to bake");
const withKey = buildAgentConfig({ url: "https://siem.example.com", enrollToken: "exse_fleet", serverSigningKey: realKey });
ok(withKey.serverSigningKey === realKey, "msi-configure.js: buildAgentConfig writes the property into agent-config.json as serverSigningKey");
ok(JSON.stringify(Object.keys(withKey).sort()) === JSON.stringify(["enrollToken", "serverSigningKey", "tlsVerify", "url"]),
  "…as one more field beside url / credential / tlsVerify, nothing else changed");
ok(!("serverSigningKey" in buildAgentConfig({ url: "https://siem.example.com", enrollToken: "exse_fleet", serverSigningKey: "" })),
  "an UNSET msiexec property arrives as \"\" and writes no serverSigningKey at all (first-contact pinning, as before) — not a key of \"\"");
ok(!("serverSigningKey" in buildAgentConfig({ url: "https://siem.example.com", enrollToken: "exse_fleet" })),
  "…and an absent argument is the same as unset");
ok(buildAgentConfig({ url: "https://siem.example.com", apiKey: "exs_one", serverSigningKey: `  ${realKey}  ` }).serverSigningKey === realKey,
  "surrounding whitespace (a GPO command line is full of it) is trimmed off the key");
throws(() => buildAgentConfig({ url: "https://siem.example.com", enrollToken: "exse_fleet", serverSigningKey: "not-a-key" }), /EXSIEM_SERVER_SIGNING_KEY is not a base64 Ed25519 public key/,
  "a value that is set but not an Ed25519 key FAILS the install (an agent that refuses everything under an unusable pin is worse than a visible msiexec error)");
throws(() => buildAgentConfig({ url: "https://siem.example.com", enrollToken: "exse_fleet", serverSigningKey: Buffer.from(realKey, "base64").toString("base64url") }), /not a base64 Ed25519 public key/,
  "…including a non-canonical encoding of the real key, which is not the string the server pins");

const installerSrc = readFileSync(join(ROOT, "server/agentInstaller.ts"), "utf8");
const msiBuilder = installerSrc.slice(installerSrc.indexOf("function buildWindowsMsi("), installerSrc.indexOf("\n}\n", installerSrc.indexOf("function buildWindowsMsi(")));
ok(/const signingKey = installerSigningKey\(\);/.test(msiBuilder) && /EXSIEM_SERVER_SIGNING_KEY: signingKey/.test(msiBuilder),
  "server/agentInstaller.ts: buildWindowsMsi bakes installerSigningKey() as EXSIEM_SERVER_SIGNING_KEY (the same key every other installer writes as serverSigningKey)");
ok(/\.\.\.\(signingKey \? \{ EXSIEM_SERVER_SIGNING_KEY: signingKey \} : \{\}\)/.test(msiBuilder),
  "…and omits the property, rather than baking an empty one, when this server has no key to offer");

// Refusals that never reach msitools: the allowlist and IDT checks come first.
console.log("\n── static: refusals decided before any tool runs ──");
throws(() => bakeMsiProperties("/nonexistent.msi", { INSTALLFOLDER: "C:\\evil" } as any), /non-allowlisted/,
  "a property outside the allowlist is refused, even a real MSI one");
throws(() => bakeMsiProperties("/nonexistent.msi", {} as any), /no properties/, "baking nothing is an error, not a silent copy");
throws(() => bakeMsiProperties("/nonexistent.msi", { EXSIEM_SERVER_SIGNING_KEY: "a\tb" } as any), /tab or newline/,
  "a tab in the signing key is refused (it would split the IDT row) — the validated base64 the installer passes never carries one");

// ── Bake: needs the tools ─────────────────────────────────────────────────────
const inCi = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
if (!have("msibuild") || !have("msiinfo") || !have("wixl")) {
  const msg = "msitools and/or wixl are not installed (apt install msitools wixl)";
  if (inCi) { console.log(`\n  ✗ FAIL: ${msg} — CI must provide them; a missing tool is a broken job, not a pass.`); process.exit(1); }
  console.log(`\n  NOT VERIFIED: ${msg}. The MSI baking path did not run; the static pins above did.`);
  finish("✅ Static MSI pins hold (baking NOT VERIFIED here — no msitools).");
  process.exit(0);
}

const work = mkdtempSync(join(tmpdir(), "exsiem-msi-test-"));
try {
  // ── Fixture: the same property declarations as packaging/msi/ExSIEMAgent.wxs ──
  // Generated from the allowlist, so a property added there is declared here.
  writeFileSync(join(work, "payload.txt"), "fixture payload\n");
  writeFileSync(join(work, "fixture.wxs"), `<?xml version="1.0"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="ExSIEM Fixture" Language="1033" Version="1.0.0" Manufacturer="t" UpgradeCode="6f3a1d84-6c1e-4c1f-9a2f-6b6f2a5e4d11">
    <Package InstallerVersion="200" Compressed="yes"/>
${allowlist.map((p) => `    <Property Id="${p}" Secure="yes"/>`).join("\n")}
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
  ok(!("EXSIEM_SERVER_SIGNING_KEY" in before), "…and neither has EXSIEM_SERVER_SIGNING_KEY");
  // wixl (WiX 3 dialect) does not emit SecureCustomProperties for Secure="yes";
  // WiX 5 does, so the shipped package has it and the fixture does not. That is
  // a fixture difference, not a baking property, so it is recorded rather than
  // asserted. What IS asserted below: whatever the row holds, baking leaves it
  // byte-identical.
  console.log(`  (fixture SecureCustomProperties: ${JSON.stringify(before.SecureCustomProperties ?? null)} — wixl/WiX3; the CI package carries the four names)`);

  // ── Per-agent bake: URL + key + signing key ──
  console.log("\n── per-agent bake ──");
  const baked = bakeMsiProperties(src, { EXSIEM_URL: "https://siem.example.com", EXSIEM_API_KEY: "exs_0123456789abcdef", EXSIEM_SERVER_SIGNING_KEY: realKey! });
  const p1 = readMsiProperties(baked);
  ok(p1.EXSIEM_URL === "https://siem.example.com", "EXSIEM_URL is baked as a Property-table default");
  ok(p1.EXSIEM_API_KEY === "exs_0123456789abcdef", "EXSIEM_API_KEY is baked");
  ok(p1.EXSIEM_SERVER_SIGNING_KEY === realKey, "EXSIEM_SERVER_SIGNING_KEY is baked, byte-for-byte the server's public key");
  ok(buildAgentConfig({ url: p1.EXSIEM_URL, apiKey: p1.EXSIEM_API_KEY, enrollToken: "", serverSigningKey: p1.EXSIEM_SERVER_SIGNING_KEY }).serverSigningKey === realKey,
    "…and read back out of the package, the config writer turns it into serverSigningKey — the whole path from bake to agent-config.json");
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
  ok(!("EXSIEM_SERVER_SIGNING_KEY" in p2), "…and a bake that names no signing key leaves the property absent (no row of \"\")");

  // ── Re-bake replaces, never duplicates ──
  console.log("\n── re-bake ──");
  const bakedPath = join(work, "baked.msi"); writeFileSync(bakedPath, baked);
  const rebaked = readMsiProperties(bakeMsiProperties(bakedPath, { EXSIEM_URL: "https://other.example.com", EXSIEM_API_KEY: "exs_second" }));
  ok(rebaked.EXSIEM_URL === "https://other.example.com" && rebaked.EXSIEM_API_KEY === "exs_second",
    "baking an already-baked package REPLACES the values");
  ok(rebaked.EXSIEM_SERVER_SIGNING_KEY === realKey, "…and a property the re-bake does not name keeps its earlier value");
  const dupCheck = execFileSync("msiinfo", ["export", (() => { const p = join(work, "rb.msi"); writeFileSync(p, bakeMsiProperties(bakedPath, { EXSIEM_URL: "https://x", EXSIEM_API_KEY: "exs_x", EXSIEM_SERVER_SIGNING_KEY: realKey! })); return p; })(), "Property"], { encoding: "utf8" });
  ok((dupCheck.match(/^EXSIEM_URL\t/gm) ?? []).length === 1 && (dupCheck.match(/^EXSIEM_SERVER_SIGNING_KEY\t/gm) ?? []).length === 1,
    "…and leaves exactly ONE row per property (msibuild -i overwrites the table)");

  // ── Refusals ──
  console.log("\n── refusals ──");
  throws(() => bakeMsiProperties(src, { EXSIEM_URL: "https://a\tb", EXSIEM_API_KEY: "k" } as any), /tab or newline/,
    "a tab in a value is refused (it would split the IDT row)");
  throws(() => bakeMsiProperties(src, { EXSIEM_URL: "https://a\nEXSIEM_API_KEY\tinjected", EXSIEM_API_KEY: "k" } as any), /tab or newline/,
    "a newline in a value is refused (it would smuggle a second row)");
  throws(() => bakeMsiProperties(src, { EXSIEM_URL: "", EXSIEM_API_KEY: "k" } as any), /empty/, "an empty value is refused");
} finally {
  rmSync(work, { recursive: true, force: true });
}

finish("✅ A cached MSI becomes a per-agent (or per-fleet) executable with the config — and the server's signing key — inside.");
