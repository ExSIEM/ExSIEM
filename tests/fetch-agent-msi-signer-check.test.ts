/**
 * The Windows agent MSI can be held to a publisher identity, not just a hash.
 *
 * The MSI executes as SYSTEM on every endpoint it reaches, and the only check
 * a server made before caching it was the SHA-256 sidecar — fetched from the
 * same release as the package (2.1313.0 audit, M-14). That detects a corrupted
 * download. It does not authenticate the publisher: whoever holds release
 * authority can publish a package and its matching sidecar together, and the
 * check passes. A signature from the organisation's own code-signing
 * certificate is a second trust domain that release authority does not hold.
 *
 * Two halves, both pinned here:
 *
 *   • .github/workflows/agent-msi.yml signs and RFC 3161-timestamps the MSI
 *     when — and only when — the repository owner has supplied a certificate
 *     (secrets MSI_SIGNING_PFX_BASE64 / MSI_SIGNING_PFX_PASSWORD, variable
 *     MSI_SIGNING_SUBJECT), verifies the result with `signtool verify /pa`,
 *     refuses a signer whose subject is not MSI_SIGNING_SUBJECT, writes the
 *     checksum sidecar AFTER signing (a signature changes the bytes), and
 *     states UNSIGNED in the job summary otherwise. No certificate exists in
 *     this environment, so the workflow half is checked by parsing, not by
 *     running it.
 *   • tools/fetch-agent-msi.sh, when EXSIEM_MSI_EXPECTED_SIGNER is set,
 *     caches the package only if `osslsigncode verify` accepts its signature
 *     and that CN signed it — and fails closed when osslsigncode is missing,
 *     the signature is invalid, or the signer is anyone else. This half IS
 *     run: the script is driven end to end with `--from` against a file that
 *     passes every other check, with a stub osslsigncode on PATH that prints
 *     what the real one prints.
 *
 * Run: npx tsx tests/fetch-agent-msi-signer-check.test.ts
 */
import { load as loadYaml } from "js-yaml";
import { spawnSync } from "child_process";
import { createHash } from "crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = join(ROOT, "tools", "fetch-agent-msi.sh");

console.log("\n── the build signs only with the organisation's certificate, and proves who signed ──");
{
  const src = readFileSync(join(ROOT, ".github", "workflows", "agent-msi.yml"), "utf8");
  const doc: any = loadYaml(src);
  const steps: any[] = doc?.jobs?.["build-msi"]?.steps ?? [];
  const run = (s: any) => String(s?.run ?? "");
  const at = (s: any) => steps.indexOf(s);

  const decide = steps.find((s) => s?.id === "signing");
  ok(!!decide, "a step with id `signing` decides whether signing material is configured");
  ok(String(decide?.env?.PFX_B64 ?? "").includes("secrets.MSI_SIGNING_PFX_BASE64") &&
     String(decide?.env?.PFX_PASSWORD ?? "").includes("secrets.MSI_SIGNING_PFX_PASSWORD"),
    "…from the MSI_SIGNING_PFX_BASE64 and MSI_SIGNING_PFX_PASSWORD secrets");
  ok(String(decide?.env?.EXPECTED_SUBJECT ?? "").includes("vars.MSI_SIGNING_SUBJECT"),
    "…and the MSI_SIGNING_SUBJECT repository variable");
  ok(/enabled=false/.test(run(decide)) && /enabled=true/.test(run(decide)),
    "…and exposes the decision as an output, since a secret cannot be read in a step-level if:");
  ok(/throw .*MSI_SIGNING_SUBJECT/.test(run(decide)),
    "a certificate with no expected subject is a failure — verifying without an identity proves nothing");

  const sign = steps.find((s) => /signtool[^\n]*sign \/fd SHA256/.test(run(s)));
  ok(!!sign, "a step signs with signtool");
  ok(String(sign?.if ?? "") === "steps.signing.outputs.enabled == 'true'", "…only when signing is enabled");
  ok(/\/tr \$env:TIMESTAMP_URL \/td SHA256/.test(run(sign)), "…with an RFC 3161 timestamp, so the signature outlives the certificate");
  ok(/finally\s*\{[\s\S]*Remove-Item \$pfx/.test(run(sign)), "…and deletes the PFX in a finally block, whatever happened");
  ok(/RUNNER_TEMP/.test(run(sign)), "…having written it only under RUNNER_TEMP");

  const verify = steps.find((s) => s?.id === "verify");
  ok(!!verify, "a step with id `verify` checks the result");
  ok(String(verify?.if ?? "") === "steps.signing.outputs.enabled == 'true'", "…only when signing is enabled");
  ok(/verify \/pa \/v/.test(run(verify)), "…with `signtool verify /pa /v` — the policy SmartScreen and msiexec apply");
  ok(/\$subject -ne \$env:EXPECTED_SUBJECT/.test(run(verify)) && /throw/.test(run(verify)),
    "…and fails unless the signer subject equals MSI_SIGNING_SUBJECT");
  ok(/TimeStamperCertificate/.test(run(verify)), "…and fails if the signature carries no timestamp");
  ok(!!sign && !!verify && at(sign) < at(verify), "verification runs after signing");

  const sidecar = steps.find((s) => /\.sha256/.test(run(s)) && /Get-FileHash/.test(run(s)));
  ok(!!sidecar, "a step writes the .sha256 sidecar");
  ok(!!sidecar && !!verify && at(verify) < at(sidecar),
    "…AFTER signing and verification — a signature changes the bytes, so a sidecar written first would fail every fetch");
  ok(!!sidecar && !sidecar.if, "…on every build, signed or not");
  ok(/UNSIGNED/.test(run(sidecar)) && /GITHUB_STEP_SUMMARY/.test(run(sidecar)),
    "…and the job summary states UNSIGNED when no certificate was configured");
  const upload = steps.find((s) => /upload-artifact/.test(String(s?.uses ?? "")));
  ok(!!upload && !!sidecar && at(sidecar) < at(upload), "the artifact upload comes after the sidecar");
  ok(/throwaway certificate/i.test(src) && /MSI_SIGNING_PFX_BASE64/.test(src.slice(0, src.indexOf("name: Agent MSI"))),
    "the header documents the mechanism and says why no throwaway certificate is generated");
}

console.log("\n── the server refuses a package the expected signer did not sign ──");
{
  const dir = mkdtempSync(join(tmpdir(), "msi-signer-"));
  const hostHasOsslsigncode = spawnSync("bash", ["-c", "command -v osslsigncode"], { encoding: "utf8" }).status === 0;
  try {
    // A file that passes every OTHER check: OLE magic, a matching sidecar.
    const msiPath = join(dir, "ExSIEMAgent-test.msi");
    const bytes = Buffer.concat([Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), Buffer.alloc(4096, 0x41)]);
    writeFileSync(msiPath, bytes);
    writeFileSync(`${msiPath}.sha256`, `${createHash("sha256").update(bytes).digest("hex")}  ExSIEMAgent-test.msi\n`);

    const stubDir = join(dir, "stub");
    mkdirSync(stubDir);
    const stub = (output: string, exit: number) =>
      writeFileSync(join(stubDir, "osslsigncode"), `#!/usr/bin/env bash\ncat <<'EOF'\n${output}\nEOF\nexit ${exit}\n`, { mode: 0o755 });

    // What osslsigncode 2.x prints for a valid signature: the signer's
    // certificate block precedes the verdict line, and a timestamp
    // certificate can follow with a Subject: line of its own.
    const goodOutput = (subject: string) => [
      "Signature Index: 0  (Primary Signature)",
      "Message digest algorithm  : SHA256",
      "",
      "Signer's certificate:",
      "\tSigner #0:",
      `\t\tSubject: ${subject}`,
      "\t\tIssuer : /C=US/O=Example CA/CN=Example Code Signing CA",
      "\t\tSerial : 0123",
      "",
      "Number of signers: 1",
      "",
      "The signature is timestamped: Sep 19 00:00:00 2026 GMT",
      "Timestamp's certificate:",
      "\tSigner #0:",
      "\t\tSubject: /C=US/O=Example TSA/CN=Example Timestamping",
      "",
      "Signature verification: ok",
      "",
      "Number of verified signatures: 1",
      "Succeeded",
    ].join("\n");

    let n = 0;
    const attempt = (label: string, env: Record<string, string | undefined>, withStub: boolean) => {
      const outDir = join(dir, `out-${++n}`);
      const path = (withStub ? `${stubDir}:` : "") + (process.env.PATH ?? "");
      const r = spawnSync("bash", [SCRIPT, "--from", msiPath], {
        encoding: "utf8",
        env: { ...process.env, ...env, PATH: path, EXSIEM_AGENT_DIST_DIR: outDir },
      });
      const cached = existsSync(outDir) && readdirSync(outDir).some((f) => f.endsWith(".msi"));
      return { r, cached, label };
    };

    // 1. Unset, on the --from path: REFUSED (2.1339.0 audit, M-07). This case
    //    used to assert the opposite — "verified against its sidecar and cached
    //    as before" — and that assertion is the finding, written down. A file
    //    handed to this script has no release behind it, and a sidecar that
    //    travels with the bytes authenticates nobody, so the locally supplied
    //    path now has to name the publisher it claims to come from.
    {
      const { r, cached } = attempt("unset", { EXSIEM_MSI_EXPECTED_SIGNER: undefined }, false);
      ok(r.status === 1 && !cached, `EXSIEM_MSI_EXPECTED_SIGNER unset on the --from path: refused, nothing cached  [exit ${r.status}]`);
      ok(/EXSIEM_MSI_EXPECTED_SIGNER is not set/.test(r.stderr) && /SYSTEM-level scheduled task/.test(r.stderr),
        "…and the message names the setting and why a SYSTEM-level package needs it");
    }
    // 1b. …unless the development-only override is spelled out in full. It is
    //     the ONE way past, it is not a truthy flag, and it announces itself.
    {
      const { r, cached } = attempt("dev override", {
        EXSIEM_MSI_EXPECTED_SIGNER: undefined,
        EXSIEM_MSI_ALLOW_UNVERIFIED: "yes-i-am-developing-exsiem",
      }, false);
      ok(r.status === 0 && cached, `EXSIEM_MSI_ALLOW_UNVERIFIED=yes-i-am-developing-exsiem: cached for local development  [exit ${r.status}]`);
      ok(/verified sha256/.test(r.stdout) && !/Authenticode/.test(r.stdout + r.stderr),
        "…the sidecar is still checked, and no signature check is attempted");
    }
    // 1c. A truthy value is not the token. "1" and "true" are what someone
    //     reaches for when a script refuses them, and neither may work.
    for (const bogus of ["1", "true", "yes"]) {
      const { r, cached } = attempt(`bogus ${bogus}`, {
        EXSIEM_MSI_EXPECTED_SIGNER: undefined,
        EXSIEM_MSI_ALLOW_UNVERIFIED: bogus,
      }, false);
      ok(r.status === 1 && !cached, `EXSIEM_MSI_ALLOW_UNVERIFIED=${bogus} is not the override token — still refused  [exit ${r.status}]`);
    }
    // 2. Set, but no osslsigncode on PATH: fail closed.
    if (hostHasOsslsigncode) {
      console.log("  ↷ SKIP: this host has osslsigncode installed, so the missing-tool case cannot be reproduced here");
    } else {
      const { r, cached } = attempt("no tool", { EXSIEM_MSI_EXPECTED_SIGNER: "Example Corp" }, false);
      ok(r.status === 1 && !cached && /osslsigncode is not installed/.test(r.stderr),
        `set with no osslsigncode: refuses, nothing cached, names the missing tool  [exit ${r.status}]`);
    }
    // 3. The expected signer signed it: cached.
    {
      stub(goodOutput("/C=US/ST=Washington/L=Redmond/O=Example Corp/CN=Example Corp"), 0);
      const { r, cached } = attempt("match", { EXSIEM_MSI_EXPECTED_SIGNER: "Example Corp" }, true);
      ok(r.status === 0 && cached && /verified Authenticode signature by CN=Example Corp/.test(r.stdout),
        `signed by CN=Example Corp, expecting Example Corp: cached, and the log says which CN was verified  [exit ${r.status}]`);
    }
    // 4. Comma-separated subject spelling: also a match.
    {
      stub(goodOutput("CN=Example Corp, O=Example Corp, C=US"), 0);
      const { r, cached } = attempt("comma form", { EXSIEM_MSI_EXPECTED_SIGNER: "Example Corp" }, true);
      ok(r.status === 0 && cached, `the comma-separated subject spelling matches too  [exit ${r.status}]`);
    }
    // 5. A valid signature from someone else: refused. This is the case the
    //    sidecar cannot catch and the whole reason the check exists.
    {
      stub(goodOutput("/C=US/O=Someone Else Ltd/CN=Someone Else Ltd"), 0);
      const { r, cached } = attempt("wrong signer", { EXSIEM_MSI_EXPECTED_SIGNER: "Example Corp" }, true);
      ok(r.status === 1 && !cached && /was signed by '\/C=US\/O=Someone Else Ltd\/CN=Someone Else Ltd', not by CN=Example Corp/.test(r.stderr),
        `a VALID signature by a different CN is refused, nothing cached, both identities named  [exit ${r.status}]`);
    }
    // 6. A CN that merely begins with the expected one: refused (whole match).
    {
      stub(goodOutput("/C=US/O=Example Corporation/CN=Example Corporation"), 0);
      const { r, cached } = attempt("prefix", { EXSIEM_MSI_EXPECTED_SIGNER: "Example Corp" }, true);
      ok(r.status === 1 && !cached, `CN=Example Corporation does not satisfy an expected "Example Corp" — the CN matches whole, not as a prefix  [exit ${r.status}]`);
    }
    // 7. The signature does not verify: refused, whatever the subject says.
    {
      stub(goodOutput("/CN=Example Corp").replace("Signature verification: ok", "Signature verification: failed"), 1);
      const { r, cached } = attempt("invalid", { EXSIEM_MSI_EXPECTED_SIGNER: "Example Corp" }, true);
      ok(r.status === 1 && !cached && /no valid Authenticode signature/.test(r.stderr),
        `an invalid signature is refused even with the right subject  [exit ${r.status}]`);
    }
    // 8. The verdict line says ok but the tool exited non-zero, or vice versa:
    //    neither alone is trusted.
    {
      stub(goodOutput("/CN=Example Corp"), 1);
      const a = attempt("rc disagrees", { EXSIEM_MSI_EXPECTED_SIGNER: "Example Corp" }, true);
      stub("Signer's certificate:\n\tSigner #0:\n\t\tSubject: /CN=Example Corp\nSignature verification: failed\n", 0);
      const b = attempt("verdict disagrees", { EXSIEM_MSI_EXPECTED_SIGNER: "Example Corp" }, true);
      ok(a.r.status === 1 && !a.cached, `exit status 1 with an "ok" verdict is refused  [exit ${a.r.status}]`);
      ok(b.r.status === 1 && !b.cached, `exit status 0 with a failed verdict is refused  [exit ${b.r.status}]`);
    }
    // 9. No subject line at all: refused rather than matched against nothing.
    {
      stub("Signature verification: ok\nSucceeded\n", 0);
      const { r, cached } = attempt("no subject", { EXSIEM_MSI_EXPECTED_SIGNER: "Example Corp" }, true);
      ok(r.status === 1 && !cached && /Could not read the signer subject/.test(r.stderr),
        `output with no signer subject is refused  [exit ${r.status}]`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log("\n── the operator can find the setting ──");
{
  const conf = readFileSync(join(ROOT, "docs", "CONFIGURATION.md"), "utf8");
  ok(/\| `EXSIEM_MSI_EXPECTED_SIGNER` \|/.test(conf), "docs/CONFIGURATION.md has an EXSIEM_MSI_EXPECTED_SIGNER entry");
  ok(/MSI_SIGNING_PFX_BASE64/.test(conf) && /MSI_SIGNING_SUBJECT/.test(conf),
    "…and names the CI-side secrets and variable that produce the signature it checks");
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  ok(/EXSIEM_MSI_EXPECTED_SIGNER/.test(readme), "README.md points at EXSIEM_MSI_EXPECTED_SIGNER where it describes the MSI");
  const deploy = readFileSync(join(ROOT, "DEPLOYMENT.md"), "utf8");
  ok(/MSI_SIGNING_PFX_BASE64/.test(deploy) && /EXSIEM_MSI_EXPECTED_SIGNER/.test(deploy),
    "DEPLOYMENT.md says how the MSI gets signed and how the server holds it to that signer");
}

console.log(`\n  MSI signer check: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ The MSI can be held to a publisher identity end to end, and an unsigned build says so.");
