/** ExSIEM — release regression test. */
/**
 * System → Certificates: the server issues its own certificates and signs the
 * Windows agent installers it hands out (server/certificates.ts).
 *
 * Every Windows installer ExSIEM served was unsigned in practice — the
 * per-agent MSI because baking its Property table breaks any signature, the
 * .exe because it is built here from node.exe with the signature removed — and
 * signing was left to the operator with no tool for it on Linux. This holds:
 *
 *   - every route that hands out a Windows installer passes it through the
 *     signer, and the generic MSI's .sha256 describes the bytes served;
 *   - a certificate issued by the internal CA, or uploaded as a PFX (legacy
 *     RC2 exports included), produces signatures osslsigncode verifies against
 *     THAT CA and no other — on a fixture MSI, and on one baked per agent;
 *   - an operator who configured signing never receives unsigned bytes: when
 *     osslsigncode is missing the download is refused, not served bare;
 *   - the CA, the HTTPS key and the signing key are stored encrypted, no route
 *     returns a private key, and every route is superadmin-only;
 *   - an HTTPS change that would cut installed agents off says so first.
 *
 * Needs openssl; the signing half also needs osslsigncode, wixl and msitools
 * (CI installs them). Standalone: npx tsx tests/certificates-sign-the-agent-installers.test.ts
 */
import { execFileSync } from "child_process";
import { X509Certificate } from "crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

process.env.DATABASE_URL ??= "postgresql://placeholder:placeholder@127.0.0.1:1/placeholder";
process.env.SESSION_SECRET ??= "test-session-secret-not-used-for-anything-0123456789";
process.env.FIELD_ENCRYPTION_KEY ??= "test-field-key-for-the-certificates-gate-0123456789";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
async function rejects(p: Promise<unknown>, re: RegExp, msg: string) {
  try { await p; ok(false, `${msg} (did not throw)`); }
  catch (e: any) { ok(re.test(String(e?.message)), `${msg}${re.test(String(e?.message)) ? "" : ` (got: ${e?.message})`}`); }
}
function have(tool: string, args = ["--help"]): boolean {
  try { execFileSync(tool, args, { stdio: "ignore" }); return true; }
  catch (e: any) { return e?.code !== "ENOENT"; }
}

const work = mkdtempSync(join(tmpdir(), "exsiem-certs-test-"));
const sh = (cmd: string, args: string[]) => execFileSync(cmd, args, { cwd: work, stdio: ["ignore", "pipe", "pipe"] }).toString();

const C = await import("../server/certificates");
const { MSI_CONTENT_TYPE, bakeMsiProperties, readMsiProperties } = await import("../server/agentMsi");
const { EXE_CONTENT_TYPE, genericExeFilename } = await import("../server/agentExe");
const { isEncrypted } = await import("../server/security");
const { validateCertKey } = await import("../server/tlsCert");

try {
  console.log("── Wiring: every Windows download goes through the signer ──");
  const routes = readFileSync(join(ROOT, "server/routes.ts"), "utf8");
  const sends = [...routes.matchAll(/res\.setHeader\("Content-Type", installer\.contentType\);/g)];
  ok(sends.length >= 3, `the installer routes send installer.contentType at ${sends.length} sites (per-agent, fleet .exe, fleet)`);
  for (const m of sends) {
    const before = routes.slice(Math.max(0, m.index! - 900), m.index!);
    const line = routes.slice(0, m.index!).split("\n").length;
    ok(/await signServedInstaller\(installer\)/.test(before), `routes.ts:${line} signs the installer before sending it`);
  }
  const msiRoute = routes.slice(routes.indexOf("app.get(['/downloads/agent/ExSIEMAgent.msi'"), routes.indexOf("app.get('/downloads/agent/ExSIEMAgent.exe'"));
  ok(msiRoute.length > 0 && /signedCopyOf\(msi,/.test(msiRoute) && !/res\.sendFile\(msi\)/.test(msiRoute),
    "the generic MSI route serves the signed copy, never the cached file directly");
  ok((msiRoute.match(/signedCopyOf\(/g) ?? []).length >= 2, "…and its .sha256 is computed over that same signed copy");
  ok(C.SIGNABLE_CONTENT_TYPES[MSI_CONTENT_TYPE] === "msi" && C.SIGNABLE_CONTENT_TYPES[EXE_CONTENT_TYPE] === "exe",
    "the signer recognises agentMsi's and agentExe's content types (kept literal there, held together here)");
  const exeSrc = readFileSync(join(ROOT, "server/agentExe.ts"), "utf8");
  ok(/await signInstaller\(built, "exe"\)/.test(exeSrc), "the generic ExSIEMAgent.exe (self-upgrade + download) is signed when it is built");

  console.log("\n── Routes: superadmin only, no private key in any response ──");
  const certRoutes = readFileSync(join(ROOT, "server/routes/certificates.ts"), "utf8");
  const decls = [...certRoutes.matchAll(/app\.(get|post|put|patch|delete)\("(\/api\/certificates[^"]*)"([^\n]*)/g)];
  ok(decls.length >= 9, `${decls.length} certificate routes declared`);
  for (const d of decls) ok(/requireSuperAdmin/.test(d[3]), `${d[1].toUpperCase()} ${d[2]} requires a superadmin`);
  const bodies = [...certRoutes.matchAll(/\.(?:json|send)\(([^;]*)\);/g)].map((m) => m[1]);
  ok(bodies.length >= 10, `${bodies.length} response bodies read`);
  // Identifiers only: the words may appear in a message telling the user what to paste.
  const leaky = bodies.filter((b) => /keyPem|pfx|password|\bkey\b|caKey/i.test(b.replace(/"[^"]*"|`[^`]*`/g, '""')));
  ok(leaky.length === 0, `no response body carries a key, a PFX or a password${leaky.length ? ` (${leaky.join(" | ")})` : ""}`);
  for (const k of Object.values(C.CERT_SETTING_KEYS)) {
    ok(/(license|secret|password|token|api[_-]?key|private)/i.test(k), `system_settings row "${k}" is one GET /api/system/settings redacts`);
  }

  console.log("\n── Signing is optional: it never stops an install ──");
  const installSh = readFileSync(join(ROOT, "install.sh"), "utf8");
  const baseTools = installSh.slice(installSh.indexOf("readonly EXSIEM_BASE_TOOLS=("), installSh.indexOf("\n)\n", installSh.indexOf("readonly EXSIEM_BASE_TOOLS=(")));
  ok(baseTools.length > 0 && !/^\s*"osslsigncode:/m.test(baseTools),
    "osslsigncode is not a REQUIRED base tool — an --offline host without it must still install (the offline preflight refuses on any missing base tool)");
  ok(/if \[\[ "\$NETWORK_OFFLINE" != "true" \]\]; then\s*\n\s*_optional_osslsigncode/.test(installSh),
    "online installs try to install it, best-effort");
  ok(/_optional_osslsigncode\(\) \{[\s\S]*?\|\| true[\s\S]*?print_warning/.test(installSh), "…and a host whose repositories lack it is warned, not stopped");

  console.log("\n── The Docker images build osslsigncode from source, pinned ──");
  const pins = new Set<string>();
  for (const f of ["Dockerfile", "deploy/Dockerfile"]) {
    const df = readFileSync(join(ROOT, f), "utf8");
    const stage = /^FROM \S+ AS osslsigncode\n([\s\S]*?)\nFROM /m.exec(df);
    ok(stage, `${f}: has an osslsigncode build stage (Alpine packages none)`);
    const body = stage?.[1] ?? "";
    const version = /^ARG OSSLSIGNCODE_VERSION=(\S+)$/m.exec(body)?.[1];
    const sha = /^ARG OSSLSIGNCODE_SHA256=([0-9a-f]{64})$/m.exec(body)?.[1];
    ok(version && sha, `${f}: the tarball is pinned by version and SHA-256`);
    ok(/sha256sum -c -/.test(body) && /\$\{OSSLSIGNCODE_SHA256\}/.test(body), `${f}: the build checks the tarball against that SHA-256 before compiling it`);
    pins.add(`${version}@${sha}`);
    const prod = df.slice(df.search(/^FROM \S+ AS production$/m));
    ok(/^COPY --from=osslsigncode \/usr\/local\/bin\/osslsigncode \/usr\/local\/bin\/osslsigncode$/m.test(prod),
      `${f}: the production image carries the binary`);
    ok(/^RUN osslsigncode --version$/m.test(prod), `${f}: …and the build fails if it cannot run there (a missing shared library)`);
  }
  ok(pins.size === 1, `both Dockerfiles pin the same osslsigncode (${[...pins].join(" vs ")})`);

  console.log("\n── Names ──");
  ok(JSON.stringify(C.normaliseHostNames([" SIEM.Example.test ", "10.0.0.5", "siem.example.test", "[fd00::1]"])) === JSON.stringify(["siem.example.test", "10.0.0.5", "fd00::1"]),
    "hostnames are trimmed, lower-cased and de-duplicated; IPv4 and IPv6 accepted");
  for (const bad of ["a b", "x/../y", "host;rm -rf", "-lead.example", "a,b"]) {
    let threw = false; try { C.normaliseHostNames([bad]); } catch { threw = true; }
    ok(threw, `"${bad}" is refused as a name`);
  }

  if (!have("openssl", ["version"])) {
    ok(false, "openssl is installed (an install prerequisite; the rest of this gate needs it)");
  } else {
    C._useMemoryStoreForTest(true);

    console.log("\n── Internal CA ──");
    const ca = await C.createInternalCa({ organisation: "Acme / Corp=1" });
    ok(/Acme Corp1 ExSIEM Internal CA/.test(ca.subject), `CA created, its subject sanitised (${ca.subject})`);
    const caPem = (await C.getInternalCa())!.certPem;
    const caX = new X509Certificate(caPem);
    ok(caX.ca && caX.subject === caX.issuer, "it is a self-signed CA certificate");
    const stored = C._memoryStoreForTest()!.get(C.CERT_SETTING_KEYS.ca)!;
    ok(isEncrypted(stored) && !stored.includes("PRIVATE KEY"), "the stored CA (with its key) is field-encrypted, not PEM at rest");
    await rejects(C.createInternalCa({}), /already exists/, "a second CA is refused unless replace is passed");
    writeFileSync(join(work, "ca.crt"), caPem);

    console.log("\n── HTTPS from the internal CA ──");
    const https = await C.issueHttpsFromCa(["siem.example.test", "10.0.0.5"]);
    const chain = C.splitPem(https.certPem);
    ok(chain.length === 2 && new X509Certificate(chain[1]).fingerprint256 === caX.fingerprint256,
      "the HTTPS certificate is installed as a full chain ending in the CA (agents can only anchor a root the server sends)");
    const leaf = new X509Certificate(chain[0]);
    ok(leaf.checkIssued(caX) && leaf.verify(caX.publicKey), "the leaf is issued and signed by the internal CA");
    ok(/DNS:siem\.example\.test/.test(leaf.subjectAltName ?? "") && /IP Address:10\.0\.0\.5/.test(leaf.subjectAltName ?? ""), "…for exactly the names asked");
    ok(validateCertKey(https.certPem, https.keyPem).valid, "…and tlsCert.validateCertKey accepts the pair installCert will write");
    ok(https.summary.daysLeft <= C.CERT_LIFETIME_DAYS.tls && https.summary.daysLeft > 800, `valid ${https.summary.daysLeft} days (≤ 825, what Apple platforms accept)`);

    console.log("\n── A change of root is announced before it cuts agents off ──");
    sh("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ss.key", "-out", "ss.crt", "-days", "30", "-subj", "/CN=install-sh-self-signed"]);
    const selfSigned = readFileSync(join(work, "ss.crt"), "utf8");
    ok(/will refuse the server/.test(C.rootChangeWarning(selfSigned, https.certPem) ?? ""), "install.sh's self-signed certificate → internal CA: warned");
    const renewal = await C.issueHttpsFromCa(["siem.example.test"]);
    ok(C.rootChangeWarning(https.certPem, renewal.certPem) === null, "internal-CA certificate → renewal from the same CA: no warning");
    ok(C.rootChangeWarning(chain[0], selfSigned) === null, "a chain whose root is not served (a public CA) → anything: no warning (agents use Node's CA list)");
    ok(C.rootChangeWarning(null, https.certPem) === null, "no certificate installed yet → no warning");

    console.log("\n── A signing request for the customer's own CA ──");
    const req = await C.createHttpsCsr({ hostnames: ["siem.corp.test"], organisation: "Corp" });
    ok(/BEGIN CERTIFICATE REQUEST/.test(req.csrPem), "a CSR is returned");
    ok(isEncrypted(C._memoryStoreForTest()!.get(C.CERT_SETTING_KEYS.csr)!), "its key waits encrypted on the server");
    writeFileSync(join(work, "r.csr"), req.csrPem);
    sh("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "corp.key", "-out", "corp.crt", "-days", "30", "-subj", "/CN=Corp Issuing CA",
      "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"]);
    sh("openssl", ["x509", "-req", "-in", "r.csr", "-CA", "corp.crt", "-CAkey", "corp.key", "-set_serial", "7", "-days", "30", "-copy_extensions", "copy", "-out", "signed.crt"]);
    const signedByCorp = readFileSync(join(work, "signed.crt"), "utf8");
    const key = await C.pendingKeyFor(signedByCorp + readFileSync(join(work, "corp.crt"), "utf8"));
    ok(key !== null && validateCertKey(signedByCorp, key).valid, "the certificate the customer's CA issued is paired with the pending key — nothing to paste but the certificate");
    ok((await C.pendingKeyFor(chain[0])) === null, "a certificate for some other key is not paired with it");

    console.log("\n── What may sign code ──");
    ok(C.codeSigningProblems(chain[0]).some((p) => /not for code signing/.test(p)), "an HTTPS certificate is refused for code signing");
    ok(C.codeSigningProblems(caPem).some((p) => /CA certificate/.test(p)), "a CA certificate is refused for code signing");

    const signTools = have("osslsigncode", ["--version"]) && have("wixl") && have("msibuild") && have("msiinfo");
    if (!signTools) {
      ok(false, "osslsigncode, wixl and msitools are installed (apt install osslsigncode wixl msitools) — the signing half cannot run without them");
    } else {
      const verify = (file: string, caFile: string) => {
        try { return execFileSync("osslsigncode", ["verify", "-CAfile", caFile, "-in", file], { stdio: ["ignore", "pipe", "pipe"] }).toString(); }
        catch (e: any) { return `FAILED ${e?.stdout ?? ""}`; }
      };
      writeFileSync(join(work, "payload.txt"), "fixture\n");
      writeFileSync(join(work, "f.wxs"), `<?xml version="1.0"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi"><Product Id="*" Name="Fixture" Language="1033" Version="1.0.0" Manufacturer="T" UpgradeCode="11111111-2222-3333-4444-555555555555"><Package InstallerVersion="200" Compressed="yes"/><Media Id="1" Cabinet="a.cab" EmbedCab="yes"/><Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="ProgramFilesFolder"><Directory Id="D" Name="T"><Component Id="C" Guid="22222222-2222-3333-4444-555555555555"><File Id="F" Source="payload.txt"/></Component></Directory></Directory></Directory><Feature Id="M" Level="1"><ComponentRef Id="C"/></Feature><Property Id="EXSIEM_URL" Secure="yes"/><Property Id="EXSIEM_API_KEY" Secure="yes"/></Product></Wix>`);
      sh("wixl", ["-o", "fixture.msi", "f.wxs"]);
      const fixture = readFileSync(join(work, "fixture.msi"));

      console.log("\n── Nothing configured: installers pass through unsigned ──");
      await C.refreshSigningIdentity();
      const passthrough = await C.signInstaller(fixture, "msi");
      ok(!passthrough.signed && passthrough.body.equals(fixture), "no certificate → the bytes are unchanged and reported unsigned");

      console.log("\n── A code-signing certificate from the internal CA ──");
      const cs = await C.issueCodeSigningFromCa("Acme");
      ok(/Acme Agent Publisher/.test(cs.subject), `issued: ${cs.subject}`);
      ok(C.signingState().active, "signing is active");
      ok(!C._memoryStoreForTest()!.get(C.CERT_SETTING_KEYS.signing)!.includes("MII"), "the stored PFX is encrypted, not base64 at rest");
      const signed = await C.signInstaller(fixture, "msi");
      writeFileSync(join(work, "signed.msi"), signed.body);
      const v = verify(join(work, "signed.msi"), join(work, "ca.crt"));
      ok(signed.signed && /Signature verification: ok/.test(v), "the MSI is Authenticode-signed and verifies against the internal CA");
      ok(/Acme Agent Publisher/.test(v), "…naming the publisher");
      writeFileSync(join(work, "other.crt"), readFileSync(join(work, "ss.crt")));
      ok(/^FAILED/.test(verify(join(work, "signed.msi"), join(work, "other.crt"))), "…and does NOT verify against an unrelated CA");

      const resigned = await C.signInstaller(signed.body, "msi");
      writeFileSync(join(work, "resigned.msi"), resigned.body);
      ok(/Number of verified signatures: 1\b/.test(verify(join(work, "resigned.msi"), join(work, "ca.crt"))),
        "re-signing an already-signed package (the CI-signed generic MSI) leaves exactly one signature");

      console.log("\n── The per-agent MSI: baked, THEN signed ──");
      const baked = bakeMsiProperties(join(work, "fixture.msi"), { EXSIEM_URL: "https://siem.example.test", EXSIEM_API_KEY: "exs_test" });
      writeFileSync(join(work, "baked.msi"), baked);
      ok(/^FAILED/.test(verify(join(work, "baked.msi"), join(work, "ca.crt"))), "a baked MSI carries no valid signature on its own");
      const served = await C.signServedInstaller({ filename: "ExSIEMAgent.msi", contentType: MSI_CONTENT_TYPE, body: baked });
      writeFileSync(join(work, "served.msi"), served.body);
      ok(served.signed && /Signature verification: ok/.test(verify(join(work, "served.msi"), join(work, "ca.crt"))), "the download route's signer signs it");
      ok(readMsiProperties(served.body).EXSIEM_URL === "https://siem.example.test", "…and the baked URL survives signing");
      const ps1 = await C.signServedInstaller({ filename: "install.ps1", contentType: "text/plain", body: Buffer.from("Write-Host hi") });
      ok(!ps1.signed && ps1.body.toString() === "Write-Host hi", "a non-Windows-binary installer passes through untouched");

      console.log("\n── The generic MSI and EXE are cached per certificate ──");
      const cacheDir = join(work, "signed-cache");
      const first = await C.signedCopyOf(join(work, "fixture.msi"), cacheDir, "msi");
      ok(first !== join(work, "fixture.msi") && (await C.signedCopyOf(join(work, "fixture.msi"), cacheDir, "msi")) === first, "a signed copy is made once and reused");
      const exeNamed = genericExeFilename();
      ok(exeNamed.includes(`-s${C.currentSigningIdentity()!.id}`), `the generic .exe is named by its signer (${exeNamed}) — its manifest sha256 is of the signed bytes`);
      await C.issueCodeSigningFromCa("Acme");
      ok((await C.signedCopyOf(join(work, "fixture.msi"), cacheDir, "msi")) !== first, "a new certificate produces a new signed copy, not the old signature");
      ok(genericExeFilename() !== exeNamed, "…and a new .exe name");

      console.log("\n── The customer's own certificate, as a PFX ──");
      writeFileSync(join(work, "cs.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n");
      sh("openssl", ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "corpcs.key", "-out", "corpcs.csr", "-subj", "/O=Corp/CN=Corp Code Signing"]);
      sh("openssl", ["x509", "-req", "-in", "corpcs.csr", "-CA", "corp.crt", "-CAkey", "corp.key", "-set_serial", "9", "-days", "30", "-extfile", "cs.ext", "-out", "corpcs.crt"]);
      sh("openssl", ["pkcs12", "-export", "-legacy", "-inkey", "corpcs.key", "-in", "corpcs.crt", "-certfile", "corp.crt", "-passout", "pass:Pa55-word", "-out", "legacy.pfx"]);
      await rejects(C.uploadCodeSigningPfx(readFileSync(join(work, "legacy.pfx")), "wrong"), /password is wrong/, "a wrong PFX password is refused by name");
      const up = await C.uploadCodeSigningPfx(readFileSync(join(work, "legacy.pfx")), "Pa55-word");
      ok(/Corp Code Signing/.test(up.subject), "a legacy (RC2) PFX — what Windows exports — is accepted");
      const corpSigned = await C.signInstaller(fixture, "msi");
      writeFileSync(join(work, "corp.msi"), corpSigned.body);
      ok(/Signature verification: ok/.test(verify(join(work, "corp.msi"), join(work, "corp.crt"))), "installers are now signed by the customer's CA");
      writeFileSync(join(work, "tls.key"), https.keyPem);
      writeFileSync(join(work, "tls.crt"), chain[0]);
      sh("openssl", ["pkcs12", "-export", "-inkey", "tls.key", "-in", "tls.crt", "-passout", "pass:x", "-out", "tls.pfx"]);
      await rejects(C.uploadCodeSigningPfx(readFileSync(join(work, "tls.pfx")), "x"), /not for code signing/, "a PFX holding an HTTPS certificate is refused");

      console.log("\n── Configured, but the signer is missing: refuse, never serve unsigned ──");
      const savedPath = process.env.PATH;
      process.env.PATH = join(work, "empty-path");
      C._resetCertificateToolsForTest();
      await rejects(C.signInstaller(fixture, "msi"), /osslsigncode is not installed/, "signInstaller throws instead of returning unsigned bytes");
      process.env.PATH = savedPath;
      C._resetCertificateToolsForTest();

      console.log("\n── Turning it off ──");
      await C.removeCodeSigning();
      const off = await C.signInstaller(fixture, "msi");
      ok(!off.signed && off.body.equals(fixture) && !C.signingState().configured, "after removal, installers are unsigned again — and say so");
    }
  }
} finally {
  C._useMemoryStoreForTest(false);
  rmSync(work, { recursive: true, force: true });
}

console.log("\n═══════════════════════════════════════════════════════════════");
console.log(`  Certificates gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════════════════");
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
