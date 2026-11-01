/** ExSIEM — release regression test. */
/**
 * A Windows agent reaches a server that uses ExSIEM's own default certificate.
 *
 * THE DEFECT. install.sh's recommended transport is "HTTPS, self-signed", and
 * the Docker TLS overlay's default is Caddy's internal CA. Every Windows
 * installer baked `tlsVerify: true` and nothing else. The agent runs on Node
 * 22.12, which verifies against the CA list compiled into Node — never the
 * Windows certificate store — so on the default install every Windows agent
 * failed its first handshake, and the installer told the user to "install the
 * CA on this machine", which Node never reads. On a loopback address the same
 * failure was reported as "nothing answered there".
 *
 * WHAT THIS HOLDS, end to end and against real TLS:
 *   1. the server decides what an agent must trust from a handshake with its
 *      own address — self-signed, private CA, Caddy-style published root, the
 *      name-mismatch pin, and the honest "unknown" cases;
 *   2. every Windows installer carries it (.exe bake, PowerShell, MSI
 *      properties and configurator), and a cached MSI that cannot pass it on
 *      is refused rather than shipped;
 *   3. the REAL executable — built by buildSeaExecutable and run — installs
 *      against an install.sh-style self-signed server, writes server-ca.pem,
 *      and the agent it installed then registers over TLS with it, keeping
 *      its output in agent.log. Without the carried certificate the same
 *      executable refuses, with advice that names the right fix;
 *   4. the Windows-only reach paths as pure functions and through a real
 *      CONNECT proxy: the WinHTTP blob, Internet Settings, bypass lists, the
 *      TLS-inspection retry with the Windows roots, the UAC relaunch quoting;
 *   5. the PowerShell installer's certificate callback, run in PowerShell;
 *   6. the wiring (routes, capability endpoint, Agents page, Caddyfile, docs).
 *
 * Needs openssl. Section 2's MSI half needs msitools + wixl and section 5
 * needs PowerShell (`pwsh`, `powershell`, or PWSH=<path>); each prints NOT
 * VERIFIED on a laptop without its tool and FAILS in CI.
 *
 * Run: npx tsx tests/a-windows-agent-reaches-a-self-signed-server.test.ts
 */
import { createServer as createHttpsServer } from "node:https";
import { createServer as createHttpServer } from "node:http";
import net from "node:net";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

// The test controls every proxy decision itself; a host's own proxy settings
// (a CI runner's, a sandbox's) must not route its loopback servers elsewhere.
for (const k of ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy", "EXSIEM_PROXY"]) delete process.env[k];
process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";

const {
  resolveServerTrust, classifyPresentedChain, _resetServerTrustCache, PUBLISHED_CA_PATH, trustHeader, pemCertificates,
} = await import("../server/lib/serverTrustAnchor");
const { bakedConfigFor, buildSeaExecutable, exeToolingAvailable } = await import("../server/agentExe");
const { generateInstaller, MsiUnavailableError } = await import("../server/agentInstaller");
const { BAKEABLE_MSI_PROPERTIES, genericMsiFilename, msiPassesServerTrust, readMsiProperties } = await import("../server/agentMsi");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const req = createRequire(import.meta.url);
const sea = req(join(ROOT, "agent", "exsiem-agent-sea.js"));
const msiConfigure = req(join(ROOT, "packaging", "msi", "msi-configure.js"));
const IS_WIN = process.platform === "win32";
const IN_CI = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function notVerified(what: string) {
  if (IN_CI) ok(false, `${what} — CI must provide the tool; a missing tool is a broken job, not a pass`);
  else console.log(`  NOT VERIFIED: ${what}`);
}
const der = (pem: string) => Buffer.from(new X509Certificate(pem).raw);
const sha256 = (b: Buffer) => createHash("sha256").update(b).digest("hex");
const firstLines = (s: string, n = 3) => s.trim().split("\n").filter(Boolean).slice(-n).join(" / ");

const work = mkdtempSync(join(tmpdir(), "exsiem-trust-gate-"));
const KEY = "exs_trustgate_notasecret";

// ── certificate material ─────────────────────────────────────────────────────
try { execFileSync("openssl", ["version"], { stdio: "ignore" }); }
catch { console.log("  ✗ FAIL: openssl is required to mint the test certificates"); process.exit(1); }
const pki = join(work, "pki"); mkdirSync(pki);
function openssl(args: string[]) { execFileSync("openssl", args, { cwd: pki, stdio: "pipe" }); }
/** Exactly install.sh's command: a 10-year RSA-2048 self-signed certificate with every name in the SAN. */
function selfSigned(name: string, san: string, cn = name) {
  openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650",
    "-subj", `/CN=${cn}`, "-addext", `subjectAltName=${san}`, "-keyout", `${name}.key`, "-out", `${name}.crt`]);
  return { cert: readFileSync(join(pki, `${name}.crt`), "utf8"), key: readFileSync(join(pki, `${name}.key`), "utf8"), file: join(pki, `${name}.crt`) };
}
function rootCa(name: string) {
  openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-days", "3650",
    "-subj", `/CN=${name}`, "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-keyout", `${name}.key`, "-out", `${name}.crt`]);
  return { cert: readFileSync(join(pki, `${name}.crt`), "utf8"), key: readFileSync(join(pki, `${name}.key`), "utf8"), file: join(pki, `${name}.crt`) };
}
function issue(name: string, by: string, ext: string) {
  openssl(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", `/CN=${name}`, "-keyout", `${name}.key`, "-out", `${name}.csr`]);
  writeFileSync(join(pki, `${name}.ext`), ext);
  openssl(["x509", "-req", "-in", `${name}.csr`, "-CA", `${by}.crt`, "-CAkey", `${by}.key`, "-CAcreateserial",
    "-days", "90", "-sha256", "-extfile", `${name}.ext`, "-out", `${name}.crt`]);
  return { cert: readFileSync(join(pki, `${name}.crt`), "utf8"), key: readFileSync(join(pki, `${name}.key`), "utf8"), file: join(pki, `${name}.crt`) };
}
const selfsigned = selfSigned("selfsigned", "DNS:localhost,IP:127.0.0.1", "exsiem-gate");
const aliasOnly = selfSigned("alias", "DNS:siem.alias.example");
const stranger = selfSigned("stranger", "DNS:localhost,IP:127.0.0.1");
const root = rootCa("Gate Root CA");
const inter = issue("inter", "Gate Root CA", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n");
const leafA = issue("leafA", "Gate Root CA", "subjectAltName=IP:127.0.0.1,DNS:siem.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n");
const leafB = issue("leafB", "inter", "subjectAltName=IP:127.0.0.1,DNS:siem.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n");

// ── a stand-in ExSIEM over HTTPS ────────────────────────────────────────────
interface Siem { port: number; url: string; seen: string[]; close: () => Promise<void> }
function startSiem(cert: string, key: string, published?: string): Promise<Siem> {
  const seen: string[] = [];
  const srv = createHttpsServer({ cert, key }, (r, res) => {
    const path = (r.url ?? "").split("?")[0];
    seen.push(`${r.method} ${path} auth=${r.headers.authorization ? "yes" : "no"}`);
    r.on("data", () => { /* drain */ });
    const json = (code: number, o: unknown) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
    if (path === PUBLISHED_CA_PATH) {
      if (!published) return json(404, {});
      res.writeHead(200, { "Content-Type": "application/x-pem-file" }); return res.end(published);
    }
    if (path.startsWith("/api/health")) return json(200, { status: "healthy", version: "2.9999.0" });
    if (path.startsWith("/api/agents/config")) return json(r.headers.authorization === `Bearer ${KEY}` ? 200 : 401, { config: {} });
    if (path.startsWith("/api/agents/register")) return json(200, { agentId: "trust-gate", status: "registered" });
    if (path.startsWith("/api/agents/actions/pending")) return json(200, { actions: [] });
    if (path.startsWith("/api/agents/")) return json(200, {});
    return json(404, {});
  });
  return new Promise((resolve) => srv.listen(0, "127.0.0.1", () => {
    const port = (srv.address() as net.AddressInfo).port;
    resolve({
      port, url: `https://127.0.0.1:${port}`, seen,
      close: () => new Promise<void>((d) => { srv.closeAllConnections(); srv.close(() => d()); }),
    });
  }));
}

/** A CONNECT proxy that alone can resolve `siem.test` (to 127.0.0.1). */
function startProxy(): Promise<{ port: number; connects: string[]; close: () => Promise<void> }> {
  const connects: string[] = [];
  const srv = createHttpServer((_r, res) => { res.writeHead(405); res.end(); });
  srv.on("connect", (r, client) => {
    connects.push(String(r.url));
    const [host, port] = String(r.url).split(":");
    const up = net.connect(Number(port), host === "siem.test" ? "127.0.0.1" : host, () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      up.pipe(client); client.pipe(up);
    });
    up.on("error", () => client.destroy()); client.on("error", () => up.destroy());
    up.on("close", () => client.destroy()); client.on("close", () => up.destroy());
  });
  return new Promise((resolve) => srv.listen(0, "127.0.0.1", () => resolve({
    port: (srv.address() as net.AddressInfo).port, connects,
    close: () => new Promise<void>((d) => { srv.closeAllConnections(); srv.close(() => d()); }),
  })));
}

const servers: Siem[] = [];
try {
  // ───────────────────────── 1. the server decides from its own handshake
  console.log("\n1. what a Windows agent must trust, decided from a handshake with the server's own address");
  {
    const s1 = await startSiem(selfsigned.cert, selfsigned.key); servers.push(s1);
    const t = await resolveServerTrust(s1.url, { env: {} });
    ok(t.mode === "anchor", `install.sh's self-signed certificate is carried as the anchor (mode ${t.mode}: ${t.summary})`);
    ok(t.caPem && der(t.caPem).equals(der(selfsigned.cert)), "…and the anchor IS that certificate, byte for byte");
    ok(/self-signed/.test(t.summary), "…and the summary says so in words an operator recognises");
    ok(/^anchor; /.test(trustHeader(t)) && /^[\x20-\x7e]+$/.test(trustHeader(t)), "the response header is one ASCII line naming the mode");
    _resetServerTrustCache();
    const viaName = await resolveServerTrust(`https://localhost:${s1.port}`, { env: {} });
    ok(viaName.mode === "anchor", `…by name as well as by address (localhost is in its SAN): ${viaName.mode}`);

    const s2 = await startSiem(aliasOnly.cert, aliasOnly.key); servers.push(s2);
    const pin = await resolveServerTrust(s2.url, { env: {} });
    ok(pin.mode === "pin", `a self-signed certificate that does not name the baked address is PINNED (mode ${pin.mode}: ${pin.summary})`);
    ok(pin.fingerprint === sha256(der(aliasOnly.cert)), "…by the sha256 of its DER — the form the agent's serverFingerprint compares");
    ok(!pin.caPem, "…and no CA is carried for it: verifying against it would fail on the name");

    const s3 = await startSiem(leafA.cert + root.cert, leafA.key); servers.push(s3);
    const priv = await resolveServerTrust(s3.url, { env: {} });
    ok(priv.mode === "anchor" && priv.caPem && der(priv.caPem).equals(der(root.cert)),
      `a private CA whose root the server sends: the ROOT is carried, never the twelve-hour leaf (${priv.mode}: ${priv.summary})`);

    const s4 = await startSiem(leafA.cert, leafA.key); servers.push(s4);
    const leafOnly = await resolveServerTrust(s4.url, { env: {} });
    ok(leafOnly.mode === "unknown" && !leafOnly.caPem && !leafOnly.fingerprint,
      `a CA-issued leaf sent alone carries NOTHING — pinning it would cut the fleet off at renewal (${leafOnly.mode})`);
    ok(/sends only its own certificate/.test(leafOnly.summary) && /AGENT_SERVER_CA_FILE/.test(leafOnly.summary),
      `…and says what is wrong and what to set: ${leafOnly.summary}`);

    const s5 = await startSiem(leafB.cert + inter.cert, leafB.key, root.cert); servers.push(s5);
    const published = await resolveServerTrust(s5.url, { env: {} });
    ok(published.mode === "anchor" && published.caPem && der(published.caPem).equals(der(root.cert)),
      `a chain that stops at an intermediate, with the root published at ${PUBLISHED_CA_PATH} (Caddy's internal CA): the root is carried (${published.mode}: ${published.summary})`);
    ok(s5.seen.some((l) => l.startsWith(`GET ${PUBLISHED_CA_PATH}`)), "…fetched from the server's own published path");

    const s6 = await startSiem(leafB.cert + inter.cert, leafB.key, stranger.cert); servers.push(s6);
    const wrongPublished = await resolveServerTrust(s6.url, { env: {} });
    ok(wrongPublished.mode === "unknown" && !wrongPublished.caPem,
      `a published "root" the server's own chain does not verify against is NOT carried (${wrongPublished.mode}: ${wrongPublished.summary})`);

    const s7 = await startSiem(leafB.cert + inter.cert, leafB.key); servers.push(s7);
    const hidden = await resolveServerTrust(s7.url, { env: {} });
    ok(hidden.mode === "unknown" && /cannot see/.test(hidden.summary),
      `a chain whose root is neither sent nor published: nothing carried, and the summary names AGENT_SERVER_CA_FILE (${hidden.summary})`);

    ok(classifyPresentedChain("siem.example.com", { chain: [], publicOk: true }).mode === "public",
      "a certificate the bundled roots verify carries nothing extra");
    ok((await resolveServerTrust("http://10.0.0.5:5000", { env: {} })).mode === "plain", "plain http has nothing to verify");
    const dead = await resolveServerTrust("https://127.0.0.1:1", { env: {} });
    ok(dead.mode === "unknown" && /could not open a TLS connection/.test(dead.summary),
      `a server that cannot reach its own address says so (${dead.summary})`);

    const fromFile = await resolveServerTrust("https://nowhere.invalid", { env: { AGENT_SERVER_CA_FILE: root.file } });
    ok(fromFile.mode === "anchor" && fromFile.source === "AGENT_SERVER_CA_FILE" && fromFile.caPem && der(fromFile.caPem).equals(der(root.cert)),
      "AGENT_SERVER_CA_FILE is carried as given, with no handshake needed");
    _resetServerTrustCache();
    const badFile = await resolveServerTrust(s1.url, { env: { AGENT_SERVER_CA_FILE: join(pki, "missing.pem") } });
    ok(badFile.mode === "anchor" && /could not be read/.test(badFile.summary),
      `an unreadable AGENT_SERVER_CA_FILE is reported, and the handshake still decides (${badFile.summary})`);
  }

  // ───────────────────────── 2. every Windows installer carries it
  console.log("\n2. every Windows installer carries what the server decided");
  {
    const anchor = { mode: "anchor" as const, caPem: selfsigned.cert };
    const pinT = { mode: "pin" as const, fingerprint: sha256(der(aliasOnly.cert)) };
    const b64 = der(selfsigned.cert).toString("base64");

    ok(bakedConfigFor({ baseUrl: "https://x", apiKey: "k", trust: anchor }).serverCaPem === selfsigned.cert, ".exe: an anchor is baked as serverCaPem");
    ok(bakedConfigFor({ baseUrl: "https://x", apiKey: "k", trust: pinT }).serverFingerprint === pinT.fingerprint, ".exe: a pin is baked as serverFingerprint");
    const plainBake = bakedConfigFor({ baseUrl: "https://x", apiKey: "k", trust: { mode: "unknown" } });
    ok(!("serverCaPem" in plainBake) && !("serverFingerprint" in plainBake), ".exe: nothing decided, nothing baked");

    const pinCfg = sea.buildAgentConfig({ url: "https://x", apiKey: "k", serverFingerprint: pinT.fingerprint }, {}, null);
    ok(pinCfg.serverFingerprint === pinT.fingerprint && pinCfg.tlsVerify === false,
      ".exe: a baked pin turns tlsVerify OFF — the agent reads tlsVerify before the fingerprint, so leaving it on would ignore the pin");

    const ps1 = (t?: object) => generateInstaller("windows-ps1", { agentName: "a", apiKey: KEY, baseUrl: "https://10.0.0.5", serverTrust: t as never }, []).body.toString("utf8");
    const withCa = ps1(anchor);
    ok(withCa.includes(`$ExsiemServerCa = "${b64}"`), "PowerShell: the anchor is carried as base64 DER");
    ok(/ServerCertificateValidationCallback/.test(withCa), "PowerShell: its own downloads from the server are checked against it (not turned off)");
    ok(/\$cfg\.serverCaPath = \$caFile/.test(withCa) && /rootCertificates/.test(withCa),
      "PowerShell: the agent's config points serverCaPath at server-ca.pem, which also carries Node's roots");
    ok(ps1(pinT).includes(`$ExsiemServerPin = "${pinT.fingerprint}"`) && /\$cfg\.serverFingerprint = /.test(withCa), "PowerShell: a pin is carried and written");
    ok(ps1().includes('$ExsiemServerCa = ""') && ps1().includes('$ExsiemServerPin = ""'), "PowerShell: nothing decided, nothing carried");

    const msiCfg = msiConfigure.buildAgentConfig({ url: "https://x", apiKey: "k", serverFingerprint: pinT.fingerprint });
    ok(msiCfg.serverFingerprint === pinT.fingerprint && msiCfg.tlsVerify === false, "MSI: EXSIEM_SERVER_FINGERPRINT becomes serverFingerprint with tlsVerify off");
    const bundle: string = msiConfigure.serverCaBundle(b64);
    const bundleCerts = pemCertificates(bundle);
    ok(der(bundleCerts[0]).equals(der(selfsigned.cert)) && bundleCerts.length > 50,
      `MSI: EXSIEM_SERVER_CA becomes server-ca.pem — the anchor first, then Node's roots (${bundleCerts.length} certificates)`);
    let threw = false; try { msiConfigure.serverCaBundle("not base64!"); } catch { threw = true; }
    ok(threw, "MSI: a malformed EXSIEM_SERVER_CA fails the install rather than writing a CA file the agent cannot use");
    ok(msiConfigure.serverCaBundle("") === "", "MSI: an unset property (MSI passes \"\") writes no CA file");

    const wxs = readFileSync(join(ROOT, "packaging", "msi", "ExSIEMAgent.wxs"), "utf8");
    for (const p of ["EXSIEM_SERVER_CA", "EXSIEM_SERVER_FINGERPRINT"]) {
      ok(new RegExp(`<Property Id="${p}" Secure="yes" />`).test(wxs) && (BAKEABLE_MSI_PROPERTIES as readonly string[]).includes(p),
        `MSI: ${p} is declared Secure and bakeable`);
      ok(new RegExp(`&quot;\\[${p}\\]&quot;`).test(wxs), `MSI: the config action passes [${p}] to msi-configure.js`);
    }

    const have = (t: string) => { try { execFileSync(t, ["--help"], { stdio: "ignore" }); return true; } catch (e: any) { return e?.code !== "ENOENT"; } };
    if (!have("wixl") || !have("msiinfo") || !have("msibuild")) {
      notVerified("MSI: a cached package that cannot pass the certificate on is refused (needs msitools + wixl)");
    } else {
      const fixture = (name: string, actionValue: string) => {
        const dir = join(work, name); mkdirSync(dir);
        writeFileSync(join(dir, "payload.txt"), "fixture\n");
        writeFileSync(join(dir, "f.wxs"), `<?xml version="1.0"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="ExSIEM Trust Fixture" Language="1033" Version="1.0.0" Manufacturer="t" UpgradeCode="0b7c1e2d-3f4a-4b5c-8d6e-7f8091a2b3c4">
    <Package InstallerVersion="200" Compressed="yes"/>
${BAKEABLE_MSI_PROPERTIES.map((p) => `    <Property Id="${p}" Secure="yes"/>`).join("\n")}
    <CustomAction Id="SetWriteAgentConfig" Property="WriteAgentConfig" Value="${actionValue}"/>
    <InstallExecuteSequence><Custom Action="SetWriteAgentConfig" Before="InstallFinalize"/></InstallExecuteSequence>
    <Media Id="1" Cabinet="a.cab" EmbedCab="yes"/>
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder"><Directory Id="INSTALLFOLDER" Name="Fixture">
        <Component Id="c" Guid="1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"><File Id="f" Source="payload.txt"/></Component>
      </Directory></Directory>
    </Directory>
    <Feature Id="Main" Level="1"><ComponentRef Id="c"/></Feature>
  </Product>
</Wix>`);
        execFileSync("wixl", ["-o", join(dir, "f.msi"), join(dir, "f.wxs")], { cwd: dir, stdio: "pipe" });
        return join(dir, "f.msi");
      };
      const before = fixture("msi-old", "--url &quot;[EXSIEM_URL]&quot; --server-signing-key &quot;[EXSIEM_SERVER_SIGNING_KEY]&quot;");
      const after = fixture("msi-new", "--url &quot;[EXSIEM_URL]&quot; --server-ca &quot;[EXSIEM_SERVER_CA]&quot; --server-fingerprint &quot;[EXSIEM_SERVER_FINGERPRINT]&quot;");
      // The route finds the cached package through EXSIEM_AGENT_DIST_DIR under
      // the agent version's name; stage each fixture there in turn.
      // One directory per fixture: the support check is cached per file.
      const stage = (msi: string) => {
        const dist = join(dirname(msi), "agent-dist"); mkdirSync(dist, { recursive: true });
        process.env.EXSIEM_AGENT_DIST_DIR = dist;
        writeFileSync(join(dist, genericMsiFilename()), readFileSync(msi));
        return join(dist, genericMsiFilename());
      };
      ok(!msiPassesServerTrust(before), "MSI: a package built before the certificate properties is recognised as unable to pass them on");
      ok(msiPassesServerTrust(after), "MSI: …and one whose config action passes them is recognised as able to");
      let code: string | undefined;
      try { generateInstaller("windows", { agentName: "a", apiKey: KEY, baseUrl: "https://10.0.0.5", serverTrust: anchor, msiSourcePath: stage(before) }, []); }
      catch (e: any) { code = e instanceof MsiUnavailableError ? e.code : `other: ${e?.message}`; }
      ok(code === "no-server-trust",
        `MSI: baking a certificate into the old package is REFUSED (the route then serves the PowerShell installer) — got ${code ?? "no refusal"}`);
      const baked = generateInstaller("windows", { agentName: "a", apiKey: KEY, baseUrl: "https://10.0.0.5", serverTrust: anchor, msiSourcePath: stage(after) }, []);
      const props = readMsiProperties(baked.body);
      ok(props.EXSIEM_SERVER_CA === b64, "MSI: the current package gets EXSIEM_SERVER_CA baked, byte-identical to the anchor's DER");
      const old = generateInstaller("windows", { agentName: "a", apiKey: KEY, baseUrl: "https://10.0.0.5", serverTrust: { mode: "public" }, msiSourcePath: stage(before) }, []);
      ok(old.body.length > 1000, "MSI: a server that needs nothing carried still bakes the old package as before");
    }
  }

  // ───────────────────────── 3. the real executable, end to end
  console.log("\n3. the real executable against an install.sh-style self-signed server, and the agent it installs");
  if (IS_WIN) {
    console.log("  note: section 3 builds a Linux-hosted SEA; tests/agent-exe-build.test.ts covers the Windows-hosted build");
  } else {
    const tooling = exeToolingAvailable();
    ok(tooling.ok, `this checkout can build the executable — ${tooling.reason ?? "ok"}`);
    const siem = servers[0];
    _resetServerTrustCache();
    const decided = await resolveServerTrust(siem.url, { env: {} });
    const build = (name: string, trust?: object) => {
      const bin = join(work, name);
      writeFileSync(bin, buildSeaExecutable({
        base: process.execPath, builderNode: process.execPath, outName: name,
        baked: bakedConfigFor({ baseUrl: siem.url, apiKey: KEY, trust: trust as never }),
      }));
      chmodSync(bin, 0o755);
      return bin;
    };
    const quiet = {
      HTTP_PROXY: "", HTTPS_PROXY: "", http_proxy: "", https_proxy: "", NO_PROXY: "", no_proxy: "",
      EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR: "1", HEARTBEAT_INTERVAL: "2",
      ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false",
      ENABLE_NETWORK_MONITOR: "false", ENABLE_REMOTE_UPGRADE: "false", ENABLE_AUTO_UPGRADE: "false",
    };
    const run = (bin: string, args: string[], env: Record<string, string>, killWhen?: () => boolean, maxMs = 120_000) =>
      new Promise<{ out: string; code: number | null }>((resolve) => {
        const child = spawn(bin, args, { env: { ...process.env, ...quiet, ...env }, stdio: ["ignore", "pipe", "pipe"] });
        let out = "";
        child.stdout.on("data", (d) => { out += d.toString(); });
        child.stderr.on("data", (d) => { out += d.toString(); });
        const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } }, maxMs);
        const poll = killWhen ? setInterval(() => { if (killWhen()) { try { child.kill("SIGKILL"); } catch { /* gone */ } } }, 250) : null;
        child.on("close", (code) => { clearTimeout(timer); if (poll) clearInterval(poll); resolve({ out, code }); });
      });

    const anchored = build("sea-anchored", decided);
    const dirA = join(work, "installed-anchored");
    const a = await run(anchored, [], { EXSIEM_INSTALL_DIR: dirA });
    ok(a.code === 0, `the install succeeds against the self-signed server (exit ${a.code}) — ${firstLines(a.out)}`);
    ok(/server\s+REACHED — ExSIEM 2\.9999\.0/.test(a.out) && /credential ACCEPTED/.test(a.out),
      "…having REACHED the server and had the key ACCEPTED, over TLS, verifying the certificate");
    ok(/trust\s+the server certificate this installer carries/.test(a.out), "…and it says which certificate it trusted");
    const caFile = join(dirA, "server-ca.pem");
    const written = existsSync(caFile) ? pemCertificates(readFileSync(caFile, "utf8")) : [];
    ok(written.length > 50 && der(written[0]).equals(der(selfsigned.cert)),
      `server-ca.pem holds the server's certificate first, then the built-in roots (${written.length} certificates)`);
    const cfgA = existsSync(join(dirA, "agent-config.json")) ? JSON.parse(readFileSync(join(dirA, "agent-config.json"), "utf8")) : {};
    ok(cfgA.serverCaPath === caFile, `agent-config.json points serverCaPath at it (${cfgA.serverCaPath})`);

    const st = await run(anchored, ["--status"], { EXSIEM_INSTALL_DIR: dirA });
    ok(/trust\s+verifies the server against .*server-ca\.pem/.test(st.out), "--status says how the agent verifies the server");
    ok(/server\s+REACHED/.test(st.out), "--status re-checks the connection with the installed trust");

    // THE AGENT ITSELF, as the scheduled task runs it: --run, from the install
    // directory, reading the config the installer wrote.
    const before = siem.seen.length;
    const registered = () => siem.seen.slice(before).some((l) => l.startsWith("POST /api/agents/register") && l.endsWith("auth=yes"));
    await run(anchored, ["--run"], { EXSIEM_INSTALL_DIR: dirA }, registered, 30_000);
    ok(registered(), `the INSTALLED AGENT registers with the self-signed server over verified TLS (saw: ${siem.seen.slice(before).slice(0, 4).join(", ") || "nothing"})`);
    const log = existsSync(join(dirA, "agent.log")) ? readFileSync(join(dirA, "agent.log"), "utf8") : "";
    ok(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z /m.test(log), `its output is kept in agent.log, one timestamp per line (${log.split("\n").length} lines)`);
    const st2 = await run(anchored, ["--status"], { EXSIEM_INSTALL_DIR: dirA });
    ok(/agent log\s+.*agent\.log \(last \d+ lines\)/.test(st2.out), "--status prints the end of the agent's own log");

    // What every Windows installer produced before: the same agent, with the
    // config the installer used to write — verification on, nothing carried.
    const dirOld = join(work, "installed-before");
    mkdirSync(dirOld);
    writeFileSync(join(dirOld, "agent-config.json"), JSON.stringify({ url: siem.url, apiKey: KEY, tlsVerify: true }));
    const beforeOld = siem.seen.length;
    const oldRun = await run(anchored, ["--run"], { EXSIEM_INSTALL_DIR: dirOld }, undefined, 10_000);
    void oldRun;
    ok(!siem.seen.slice(beforeOld).some((l) => l.startsWith("POST /api/agents/register")),
      "the BEFORE config (tlsVerify, no CA) never registers — the defect, reproduced end to end");
    const oldLog = existsSync(join(dirOld, "agent.log")) ? readFileSync(join(dirOld, "agent.log"), "utf8") : "";
    ok(/self[- ]signed|SELF_SIGNED|certificate/i.test(oldLog), "…and agent.log now shows why (a certificate error), where before nothing was kept");

    const plainBin = build("sea-nothing-carried");
    const dirB = join(work, "installed-nothing-carried");
    const b = await run(plainBin, [], { EXSIEM_INSTALL_DIR: dirB });
    ok(b.code === 1 && !existsSync(join(dirB, "agent-config.json")), `with nothing carried the install refuses and writes nothing (exit ${b.code})`);
    ok(/does not trust the server's certificate/.test(b.out) && /NOT the Windows certificate store/.test(b.out),
      `…saying the agent does not read the Windows store — the old advice sent users there (${firstLines(b.out, 2)})`);
    ok(!/nothing answered/.test(b.out), "…and NOT 'nothing answered': a refused certificate is a server answering");
    ok(/--ca-file/.test(b.out), "…naming the per-machine fix");

    const c = await run(plainBin, ["--ca-file", selfsigned.file], { EXSIEM_INSTALL_DIR: join(work, "installed-ca-file") });
    ok(c.code === 0 && /server\s+REACHED/.test(c.out) && existsSync(join(work, "installed-ca-file", "server-ca.pem")),
      `--ca-file supplies the certificate on one machine (exit ${c.code})`);
    const w = await run(plainBin, ["--ca-file", stranger.file], { EXSIEM_INSTALL_DIR: join(work, "installed-wrong") });
    ok(w.code === 1 && /does not chain to the one this installer carries/.test(w.out),
      `a carried certificate the server does not match is refused as a mismatch, not as "untrusted" (${firstLines(w.out, 2)})`);
    const m = await run(plainBin, ["--ca-file", join(pki, "missing.pem")], { EXSIEM_INSTALL_DIR: join(work, "installed-missing") });
    ok(m.code === 1 && /could not be read/.test(m.out), "an unreadable --ca-file stops before anything is touched");

    const s2 = servers[1];
    _resetServerTrustCache();
    const pinDecided = await resolveServerTrust(s2.url, { env: {} });
    const pinBin = join(work, "sea-pinned");
    writeFileSync(pinBin, buildSeaExecutable({
      base: process.execPath, builderNode: process.execPath, outName: "sea-pinned",
      baked: bakedConfigFor({ baseUrl: s2.url, apiKey: KEY, trust: pinDecided }),
    }));
    chmodSync(pinBin, 0o755);
    const dirP = join(work, "installed-pinned");
    const p = await run(pinBin, [], { EXSIEM_INSTALL_DIR: dirP });
    const cfgP = existsSync(join(dirP, "agent-config.json")) ? JSON.parse(readFileSync(join(dirP, "agent-config.json"), "utf8")) : {};
    ok(p.code === 0 && /server\s+REACHED/.test(p.out), `a server whose self-signed certificate does not name its address is reached by PIN (exit ${p.code})`);
    ok(cfgP.serverFingerprint === pinDecided.fingerprint && cfgP.tlsVerify === false && !existsSync(join(dirP, "server-ca.pem")),
      "…and the agent is configured with the pin, verification-by-CA off, no CA file");
    for (const d of [dirA, dirB, dirOld, dirP]) { try { rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ } }
  }

  // ───────────────────────── 4. reaching it the way Windows would
  console.log("\n4. the proxy Windows has, a TLS-inspecting network, a refused certificate in words, the UAC relaunch, the log");
  {
    const blob = (flags: number, proxy: string, bypass: string) => {
      const p = Buffer.from(proxy, "latin1"), b = Buffer.from(bypass, "latin1");
      const out = Buffer.alloc(20 + p.length + b.length);
      out.writeUInt32LE(0x28, 0); out.writeUInt32LE(1, 4); out.writeUInt32LE(flags, 8);
      out.writeUInt32LE(p.length, 12); p.copy(out, 16); out.writeUInt32LE(b.length, 16 + p.length); b.copy(out, 20 + p.length);
      return out;
    };
    const parsed = sea.parseWinHttpSettings(blob(3, "proxy.corp:8080", "<local>;*.corp.example").toString("base64"));
    ok(parsed?.proxy === "proxy.corp:8080" && parsed?.bypass === "<local>;*.corp.example", "the WinHTTP registry blob is read from its bytes (netsh's output is translated)");
    ok(sea.parseWinHttpSettings(blob(1, "proxy.corp:8080", "")) === null, "…and 'direct access' (no proxy flag) yields no proxy even with stale bytes left in it");
    ok(sea.parseWinHttpSettings(Buffer.alloc(8)) === null, "…and a truncated value yields none rather than a guess");
    ok(sea.proxyServerToUrl("proxy:8080") === "http://proxy:8080", "Internet Settings: a bare host:port");
    ok(sea.proxyServerToUrl("http=a:80;https=b:8443;ftp=c:21") === "http://b:8443", "Internet Settings: the https= entry wins for an https server");
    ok(sea.proxyServerToUrl("http=a:80") === "http://a:80", "Internet Settings: …falling back to http=");
    ok(sea.windowsBypassMatches("<local>;*.corp.example;10.*", "siem") && sea.windowsBypassMatches("<local>", "siem") &&
       !sea.windowsBypassMatches("<local>", "siem.corp.example") && sea.windowsBypassMatches("*.corp.example", "siem.corp.example") &&
       sea.windowsBypassMatches("10.*", "10.1.2.3") && !sea.windowsBypassMatches("10.*", "110.1.2.3"),
      "the Windows bypass grammar: <local> is a dotless name, wildcards anchor at both ends");
    const cand = sea.systemProxyCandidates({
      winhttp: blob(3, "wh.corp:3128", "").toString("base64"),
      user: { enable: 1, server: "http=u:80;https=u:8443", override: "", pac: "http://wpad/proxy.pac" },
    }, "siem.example.com");
    ok(cand.candidates.map((c: any) => c.url).join(",") === "http://wh.corp:3128,http://u:8443" && cand.pac === "http://wpad/proxy.pac",
      `machine WinHTTP first, then the user's setting; a PAC script is reported, not guessed (${JSON.stringify(cand)})`);
    ok(sea.systemProxyCandidates({ winhttp: blob(3, "wh:1", "*.example.com").toString("base64") }, "siem.example.com").candidates.length === 0,
      "a host Windows bypasses is not sent through the proxy");

    // Through a real CONNECT proxy, to a name only the proxy can resolve: the
    // direct attempt fails on DNS, the WinHTTP proxy reaches it, and the proxy
    // is written into the config the SYSTEM task will read.
    const s8 = await startSiem(leafA.cert + root.cert, leafA.key); servers.push(s8);
    const proxy = await startProxy();
    try {
      const cfg: any = sea.buildAgentConfig({ url: `https://siem.test:${s8.port}`, apiKey: KEY }, {}, null);
      const plan = await sea.connectPlan(cfg, root.cert, {
        readSystemProxy: () => ({ winhttp: blob(3, `127.0.0.1:${proxy.port}`, "<local>").toString("base64") }),
        windowsRootPems: () => [],
      });
      ok(plan.pre.ok === true, `no direct route, so the machine's WinHTTP proxy is tried and REACHES the server (${JSON.stringify(plan.pre).slice(0, 200)})`);
      ok(cfg.proxyUrl === `http://127.0.0.1:${proxy.port}` && plan.notes.some((n: string) => /WinHTTP/.test(n)),
        "…and it is written into the agent's config, saying where it came from");
      ok(proxy.connects.includes(`siem.test:${s8.port}`), "…through a CONNECT tunnel, so the server's certificate is still the one verified");
    } finally { await proxy.close(); }

    // A TLS-inspecting proxy: the certificate the endpoint sees is signed by a
    // CA Windows trusts. Simulated by injecting that CA as "the Windows roots".
    const s1 = servers[0];
    const tlsCfg = sea.buildAgentConfig({ url: s1.url, apiKey: KEY }, {}, null);
    const inspected = await sea.connectPlan(tlsCfg, "", { readSystemProxy: () => null, windowsRootPems: () => [selfsigned.cert] });
    ok(inspected.pre.ok === true && inspected.notes.some((n: string) => /Windows root certificates/.test(n)),
      "a certificate only the Windows store trusts: retried with the machine's roots, and said so");
    ok(inspected.caText && pemCertificates(inspected.caText).some((c: string) => der(c).equals(der(selfsigned.cert))),
      "…and those roots are what server-ca.pem will carry");
    const notHelped = await sea.connectPlan(sea.buildAgentConfig({ url: s1.url, apiKey: KEY }, {}, null), "", { readSystemProxy: () => null, windowsRootPems: () => [stranger.cert] });
    ok(notHelped.pre.ok === false && notHelped.notes.length === 0 && notHelped.caText === null,
      "…and roots that do not help are NOT kept: the store is added only when it is what made the connection work");

    const refused = await sea.preflight(sea.buildAgentConfig({ url: s1.url, apiKey: KEY }, {}, null), null, { anchored: false });
    ok(refused.stage === "reach" && refused.kind === "tls", `a refused certificate on a loopback address is a certificate problem, not "nothing answered" (stage ${refused.stage})`);
    ok(/ALTNAME|name/i.test(sea.tlsAdvice("https://10.0.0.9", "ERR_TLS_CERT_ALTNAME_INVALID", { anchored: true })) &&
       /10\.0\.0\.9/.test(sea.tlsAdvice("https://10.0.0.9", "ERR_TLS_CERT_ALTNAME_INVALID", {})),
      "a certificate that does not name the address says which address");

    ok(sea.quoteWindowsArg("plain") === "plain" && sea.quoteWindowsArg("a b") === '"a b"' && sea.quoteWindowsArg("") === '""' &&
       sea.quoteWindowsArg('say "hi"') === '"say \\"hi\\""' && sea.quoteWindowsArg("C:\\Program Files\\x\\") === '"C:\\Program Files\\x\\\\"',
      "UAC relaunch: each argument is quoted the way CommandLineToArgvW reads it back (spaces, quotes, trailing backslashes)");
    const plan = sea.elevationPlan(["--url", "https://siem.example.com", "--ca-file", "C:\\certs\\my ca.pem", "--elevated"]);
    ok(plan.data.EXSIEM_PS_ARGS === '--url https://siem.example.com --ca-file "C:\\certs\\my ca.pem" --elevated',
      `UAC relaunch: the arguments survive, --elevated exactly once (${plan.data.EXSIEM_PS_ARGS})`);
    ok(plan.script === sea.PS_ELEVATE && !plan.script.includes("siem.example.com") && /-Verb RunAs/.test(plan.script),
      "UAC relaunch: a constant script with the arguments as data — the path rule every other PowerShell call here follows");
    let leaked = false; try { sea.assertNoDataInScript(plan.script, plan.data); } catch { leaked = true; }
    ok(!leaked, "…which the data-in-script assertion accepts");

    const logFile = join(work, "tee", "agent.log");
    mkdirSync(dirname(logFile), { recursive: true });
    const tee = spawnSync(process.execPath, ["-e",
      `const s=require(${JSON.stringify(join(ROOT, "agent", "exsiem-agent-sea.js"))});s.teeToAgentLog(${JSON.stringify(logFile)},400);` +
      `console.log("first line");console.error("an error line");for(let i=0;i<20;i++)console.log("filler "+i+" ".padEnd(30,"x"));`], { encoding: "utf8" });
    ok(tee.status === 0 && /first line/.test(tee.stdout), "the agent log copies output without swallowing it from the console");
    ok(existsSync(`${logFile}.1`) && readFileSync(logFile, "utf8").length <= 400, "…and rotates to agent.log.1 at its size limit, so a chatty agent cannot fill the disk");
    const tail = sea.agentLogTail(logFile, 3);
    ok(tail.length === 3 && /filler 19/.test(tail[2]) && /^\d{4}-\d\d-\d\dT/.test(tail[2]), `--status's tail reads the last lines, timestamped (${tail[2]})`);
  }

  // ───────────────────────── 5. the PowerShell installer's certificate check, in PowerShell
  console.log("\n5. the PowerShell installer's certificate callback, run in PowerShell");
  {
    const candidates = [process.env.PWSH, IS_WIN ? "powershell.exe" : null, "pwsh"].filter(Boolean) as string[];
    const shell = candidates.find((c) => { try { execFileSync(c, ["-NoProfile", "-Command", "1"], { stdio: "ignore" }); return true; } catch { return false; } });
    if (!shell) {
      notVerified("the PowerShell certificate callback (no pwsh/powershell; set PWSH=<path>)");
    } else {
      const installer = join(work, "inst.ps1");
      writeFileSync(installer, generateInstaller("windows-ps1", { agentName: "a", apiKey: KEY, baseUrl: "https://10.0.0.5", serverTrust: { mode: "anchor", caPem: selfsigned.cert } }, []).body);
      const check = join(work, "cb.ps1");
      writeFileSync(check, `param([string]$Installer, [string]$Dir)
$text = [IO.File]::ReadAllText($Installer)
$start = $text.IndexOf('[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {')
if ($start -lt 0) { Write-Output "NO-CALLBACK"; exit 99 }
$open = $text.IndexOf('{', $start); $depth = 0; $end = -1
for ($i = $open; $i -lt $text.Length; $i++) { if ($text[$i] -eq '{') { $depth++ } elseif ($text[$i] -eq '}') { $depth--; if ($depth -eq 0) { $end = $i; break } } }
$cb = [scriptblock]::Create($text.Substring($open + 1, $end - $open - 1))
function Cert($f) { [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $Dir $f)) }
$E = [System.Net.Security.SslPolicyErrors]
$chainErr = $E::RemoteCertificateChainErrors
$both = $E::RemoteCertificateChainErrors -bor $E::RemoteCertificateNameMismatch
$global:ExsiemPin = ""
$global:ExsiemAnchors = @(Cert "selfsigned.crt")
Write-Output ("self-own=" + (& $cb $null (Cert "selfsigned.crt") $null $chainErr))
Write-Output ("self-stranger=" + (& $cb $null (Cert "stranger.crt") $null $chainErr))
Write-Output ("self-mismatch=" + (& $cb $null (Cert "selfsigned.crt") $null $both))
Write-Output ("windows-trusted=" + (& $cb $null (Cert "stranger.crt") $null $E::None))
$global:ExsiemAnchors = @(Cert "Gate Root CA.crt")
Write-Output ("ca-leaf=" + (& $cb $null (Cert "leafA.crt") $null $chainErr))
Write-Output ("ca-stranger=" + (& $cb $null (Cert "selfsigned.crt") $null $chainErr))
$global:ExsiemAnchors = @()
$sha = [System.Security.Cryptography.SHA256]::Create()
$global:ExsiemPin = -join ($sha.ComputeHash((Cert "alias.crt").RawData) | ForEach-Object { $_.ToString("x2") })
Write-Output ("pin-own=" + (& $cb $null (Cert "alias.crt") $null $both))
Write-Output ("pin-stranger=" + (& $cb $null (Cert "stranger.crt") $null $chainErr))
`);
      const r = spawnSync(shell, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", check, "-Installer", installer, "-Dir", pki], { encoding: "utf8" });
      const got = Object.fromEntries(String(r.stdout).split(/\r?\n/).filter((l) => l.includes("=")).map((l) => l.trim().split("=")));
      const want: Record<string, string> = {
        "self-own": "True", "self-stranger": "False", "self-mismatch": "False", "windows-trusted": "True",
        "ca-leaf": "True", "ca-stranger": "False", "pin-own": "True", "pin-stranger": "False",
      };
      ok(r.status === 0, `the generated installer's callback ran in ${shell} (exit ${r.status}${r.stderr ? `: ${String(r.stderr).trim().slice(0, 200)}` : ""})`);
      for (const [k, v] of Object.entries(want)) ok(got[k] === v, `PowerShell callback ${k}: ${got[k] ?? "<none>"} (want ${v})`);
    }
  }

  // ───────────────────────── 6. the wiring
  console.log("\n6. the routes, the Agents page, the Caddyfile and the docs say what the code does");
  {
    const routes = readFileSync(join(ROOT, "server", "routes.ts"), "utf8");
    const perAgent = routes.slice(routes.indexOf('"/api/agents/:id/installer"'), routes.indexOf('"/api/agents/:id/installer"') + 9000);
    ok(perAgent.indexOf("installerTrustFor(res, os, baseUrl)") > 0 && perAgent.indexOf("installerTrustFor(res, os, baseUrl)") < perAgent.indexOf("rotateAgentApiKey(id)"),
      "per-agent download: the trust is resolved BEFORE the key rotates (it never throws, but nothing may sit between a rotation and its download)");
    ok(/buildWindowsExe\(\{ baseUrl, apiKey, trust: serverTrust \}\)/.test(routes) && /buildWindowsExe\(\{ baseUrl, enrollToken: rawToken, trust: serverTrust \}\)/.test(routes),
      "both .exe builds (per-agent and fleet) are given the trust");
    ok((routes.match(/serverTrust(,| \})/g) || []).length >= 4, "the MSI and PowerShell generators are given it on both routes, fallbacks included");
    ok((routes.match(/await installerTrustFor\(res, os, baseUrl\)/g) || []).length === 2,
      "both download routes resolve it (and expose the headers the page reads) through one helper");
    ok(/e\.code === "no-server-trust" \? null : findGenericMsi\(\)/.test(routes),
      "the fleet route does not fall back to a generic MSI that cannot carry the certificate either");
    const caps = readFileSync(join(ROOT, "server", "routes", "agentInstallerCapabilities.ts"), "utf8");
    // The guarded resolver: any signed-in user reaches this route (EXSIEM-109-012).
    ok(/resolveRequestedServerTrust\(serverAddress\.url\)/.test(caps) && /serverTrust:/.test(caps), "the install dialog's capability call reports the decision");
    const page = readFileSync(join(ROOT, "client", "src", "pages", "agents.tsx"), "utf8");
    ok(/data-testid="text-installer-trust"/.test(page), "the Agents page shows which certificate the installer carries");
    ok(/data-testid="notice-redownload-rotates-key"/.test(page), "…warns before a re-download cuts off an agent that is already connected");
    ok(/More info → Run anyway/.test(page) && /--status/.test(page) && /click <span className="font-medium">Yes<\/span>/.test(page),
      "…and walks through UAC, SmartScreen and --status");
    const caddy = readFileSync(join(ROOT, "deploy", "Caddyfile"), "utf8");
    ok(caddy.includes(`handle ${PUBLISHED_CA_PATH} {`) && /rewrite \* \/root\.crt/.test(caddy) && !/root\.key/.test(caddy.replace(/#.*$/gm, "")),
      "the Docker TLS overlay's Caddy publishes its internal root at the path the server fetches — and never the key");
    const install = readFileSync(join(ROOT, "install.sh"), "utf8");
    ok(!/agents pin this certificate's fingerprint/.test(install), "install.sh no longer claims agents pin its certificate (none did)");
    const conf = readFileSync(join(ROOT, "docs", "CONFIGURATION.md"), "utf8");
    ok(/\| `AGENT_SERVER_CA_FILE` \|/.test(conf) && /## Agents and the server's certificate/.test(conf), "docs/CONFIGURATION.md documents the setting and the mechanism");
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    ok(/It carries your server's certificate/.test(readme) && /AGENT_SERVER_CA_FILE/.test(readme), "README says so at the front door");
  }
} finally {
  for (const s of servers) { try { await s.close(); } catch { /* closed */ } }
  try { rmSync(work, { recursive: true, force: true }); } catch { /* best effort */ }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-windows-agent-reaches-a-self-signed-server: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`   - ${f}`); process.exit(1); }
