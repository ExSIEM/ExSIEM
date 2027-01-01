/** ExSIEM — release regression test. */
/**
 * A Mac or Linux agent installs and connects on a server using ExSIEM's own
 * default certificate.
 *
 * THE DEFECT. install.sh's recommended transport is "HTTPS, self-signed". The
 * Windows installers learned to carry that certificate
 * (tests/a-windows-agent-reaches-a-self-signed-server.test.ts); the macOS
 * .command, the Linux .sh, the one-line install-agent.sh and the .deb did not.
 * Worse than Windows: the Mac and Linux scripts download the agent with curl
 * (or wget), which refuses the certificate too, so on the default install they
 * stopped at the first file — curl exit 60 on the Mac, wget exit 5 on Linux —
 * with curl's own message as the last line and nothing installed. Had they got
 * past it, the agent (Node, which reads neither the macOS keychain nor
 * /etc/ssl) would have failed its first handshake as well.
 *
 * WHAT THIS HOLDS, against real TLS (a stand-in server minted with install.sh's
 * own openssl command), running the REAL generated scripts and then the REAL
 * agent each one installed:
 *   1. the server resolves the certificate for the Mac, Linux and .deb
 *      downloads, not only Windows;
 *   2. each script installs against the self-signed server, writes
 *      server-ca.pem (that certificate first, then Node's roots) and points
 *      serverCaPath at it — and the agent it installed REGISTERS over verified
 *      TLS, while the config the scripts used to write does not;
 *   3. a different certificate under the same names is refused, with advice;
 *   4. a self-signed certificate that does not name the address is pinned: the
 *      script's downloads by its key, the agent by its sha256 — and a
 *      different key is refused;
 *   5. with nothing carried the script says what to set on the server;
 *   6. the .deb carries the same, built on the server;
 *   7. the one-liner carries it only for a configured address; the Agents
 *      page shows the decision for these installers and tells a Mac user to
 *      use Terminal rather than double-click.
 *
 * Only launchctl and systemctl are stubbed (and `id`, so a CI runner that is
 * not root can run the install into a temporary directory). On Linux the macOS
 * script runs with GNU tools; platform-gates.yml runs this gate on macos-latest
 * too, where it runs with the Mac's own bash 3.2, curl and BSD stat.
 *
 * Needs openssl and curl; the wget path needs wget and the .deb check needs ar
 * — each prints NOT VERIFIED on a machine without it and FAILS in CI.
 *
 * Run: npx tsx tests/a-mac-or-linux-agent-reaches-a-self-signed-server.test.ts
 */
import { createServer as createHttpsServer } from "node:https";
import net from "node:net";
import { execFileSync, spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

for (const k of ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy", "EXSIEM_PROXY"]) delete process.env[k];
process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";

const { resolveServerTrust, installerTrustFor, bootstrapInstallerTrust, _resetServerTrustCache, pemCertificates } = await import("../server/lib/serverTrustAnchor");
const { generateInstaller, shellTrust } = await import("../server/agentInstaller");
const { AGENT_INSTALLER_OPTIONS, TRUST_CARRYING_INSTALLER_VARIANTS } = await import("../shared/agentInstallers");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const IN_CI = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
const IS_MAC = process.platform === "darwin";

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
const has = (tool: string) => { try { execFileSync("sh", ["-c", `command -v ${tool}`], { stdio: "ignore" }); return true; } catch { return false; } };
const der = (pem: string) => Buffer.from(new X509Certificate(pem).raw);
const sha256 = (b: Buffer) => createHash("sha256").update(b).digest("hex");
const tail = (s: string, n = 3) => s.trim().split("\n").filter(Boolean).slice(-n).join(" / ");

if (!has("openssl") || !has("curl")) { console.log("  ✗ FAIL: openssl and curl are required"); process.exit(1); }
// On a Mac, the system's own bash (3.2 — what a .command runs under) and, for
// minting, Homebrew's OpenSSL when present (LibreSSL's req lacks options used here).
const BASH = IS_MAC ? "/bin/bash" : "bash";
const OPENSSL = ["/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"].find((p) => IS_MAC && existsSync(p)) ?? "openssl";

const work = mkdtempSync(join(tmpdir(), "exsiem-unix-trust-"));
const KEY = "exs_unixtrust_notasecret";

// ── certificate material: exactly install.sh's command, plus a private CA ─────
const pki = join(work, "pki"); mkdirSync(pki);
const openssl = (args: string[]) => execFileSync(OPENSSL, args, { cwd: pki, stdio: "pipe" });
function selfSigned(name: string, san: string) {
  openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650",
    "-subj", `/CN=${name}`, "-addext", `subjectAltName=${san}`, "-keyout", `${name}.key`, "-out", `${name}.crt`]);
  return { cert: readFileSync(join(pki, `${name}.crt`), "utf8"), key: readFileSync(join(pki, `${name}.key`), "utf8") };
}
const selfsigned = selfSigned("exsiem-gate", "DNS:localhost,IP:127.0.0.1");
const impostor = selfSigned("impostor", "DNS:localhost,IP:127.0.0.1");
const aliasOnly = selfSigned("alias", "DNS:siem.alias.example");
const aliasImpostor = selfSigned("alias-impostor", "DNS:siem.alias.example");
openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-days", "3650",
  "-subj", "/CN=Gate Root CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
  "-keyout", "root.key", "-out", "root.crt"]);
openssl(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=leaf", "-keyout", "leaf.key", "-out", "leaf.csr"]);
writeFileSync(join(pki, "leaf.ext"), "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n");
openssl(["x509", "-req", "-in", "leaf.csr", "-CA", "root.crt", "-CAkey", "root.key", "-CAcreateserial", "-days", "90", "-sha256", "-extfile", "leaf.ext", "-out", "leaf.crt"]);
const root = readFileSync(join(pki, "root.crt"), "utf8");
const leaf = { cert: readFileSync(join(pki, "leaf.crt"), "utf8") + root, key: readFileSync(join(pki, "leaf.key"), "utf8") };

// ── a stand-in ExSIEM: the agent's files, its health and register endpoints ───
interface Siem { url: string; seen: string[]; close: () => Promise<void> }
function startSiem(cert: string, key: string): Promise<Siem> {
  const seen: string[] = [];
  const srv = createHttpsServer({ cert, key }, (r, res) => {
    const path = (r.url ?? "").split("?")[0];
    seen.push(`${r.method} ${path} auth=${r.headers.authorization ? "yes" : "no"}`);
    r.on("data", () => { /* drain */ });
    const json = (code: number, o: unknown) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
    if (path.startsWith("/downloads/agent/")) {
      const f = join(ROOT, "agent", path.slice("/downloads/agent/".length));
      if (!f.includes("..") && existsSync(f)) { res.writeHead(200); return res.end(readFileSync(f)); }
      return json(404, {});
    }
    if (path.startsWith("/api/health")) return json(200, { status: "healthy", version: "2.9999.0" });
    if (path.startsWith("/api/agents/register")) return json(200, { agentId: "unix-trust-gate", status: "registered" });
    if (path.startsWith("/api/agents/actions/pending")) return json(200, { actions: [] });
    if (path.startsWith("/api/agents/")) return json(200, {});
    return json(404, {});
  });
  return new Promise((resolve) => srv.listen(0, "127.0.0.1", () => {
    const port = (srv.address() as net.AddressInfo).port;
    resolve({ url: `https://127.0.0.1:${port}`, seen, close: () => new Promise<void>((d) => { srv.closeAllConnections(); srv.close(() => d()); }) });
  }));
}

// ── running a generated script into a temporary directory ────────────────────
// Only the paths are moved and the service managers stubbed. Node is offered at
// the script's own "already installed" path ($INSTALL_DIR/node/bin/node), so no
// runtime is downloaded and nothing about the trust handling is bypassed.
const stubs = join(work, "stubs"); mkdirSync(stubs);
writeFileSync(join(stubs, "launchctl"), `#!/bin/sh\necho "launchctl $*" >> "${work}/service.log"\n`); chmodSync(join(stubs, "launchctl"), 0o755);
// systemctl answers is-active the way a real unit does while it starts —
// "activating", then "active" — because the installer reads the state back
// rather than trust restart's exit code. The stub used to print nothing, so on
// a host WITH systemd (every CI runner) the installer saw no state, reported
// "INSTALLED, but the agent is NOT running" and exited 1; on a host without
// systemd the branch never ran, which is why the test passed there. Builtins
// only: it also runs under the wget case's minimal PATH.
writeFileSync(join(stubs, "systemctl"), [
  "#!/bin/sh",
  `echo "systemctl $*" >> "${work}/service.log"`,
  // "is it running now?", asked before the files are replaced: a fresh install, so no.
  'if [ "$1" = "is-active" ] && [ "$2" = "--quiet" ]; then exit 3; fi',
  'if [ "$1" = "is-active" ]; then',
  `  f="${work}/is-active.count"; n=0; [ -f "$f" ] && read -r n < "$f"; n=$((n + 1)); echo "$n" > "$f"`,
  '  if [ $((n % 2)) -eq 1 ]; then echo activating; exit 3; fi',
  '  echo active',
  "fi",
  "",
].join("\n")); chmodSync(join(stubs, "systemctl"), 0o755);
// Which branch the Linux installer takes is pinned, not left to the host: it
// looks for systemd at EXSIEM_SYSTEMD_MARKER_DIR (default /run/systemd/system).
// One Linux case runs each branch, so both are exercised on every machine.
const SYSTEMD_ON = join(work, "run-systemd-system"); mkdirSync(SYSTEMD_ON);
const SYSTEMD_OFF = join(work, "no-systemd-here");
const realId = execFileSync("sh", ["-c", "command -v id"], { encoding: "utf8" }).trim();
writeFileSync(join(stubs, "id"), `#!/bin/sh\n[ "$1" = "-u" ] && { echo 0; exit 0; }\nexec ${realId} "$@"\n`); chmodSync(join(stubs, "id"), 0o755);
// The installer makes root the owner of what it installs; whoever runs this is not root.
writeFileSync(join(stubs, "chown"), "#!/bin/sh\nexit 0\n"); chmodSync(join(stubs, "chown"), 0o755);

let n = 0;
// The installer's own trust test for a Node it is about to run as root (the
// file, every link to it and every directory above are root's alone) is
// answered "yes" here: this fixture's Node is a link in a temporary directory,
// which that test rightly refuses — and then downloads a replacement. The
// test itself is executed in removing-the-linux-agent-removes-it.test.ts.
// /usr/local/bin is relocated too: the launcher used to be written to the
// REAL /usr/local/bin/exsiem-console of whoever ran this as root, and the
// test failed for everyone else.
function relocate(body: string, dir: string): string {
  const out = body.replaceAll("/opt/exsiem-agent", dir)
    .replaceAll("/Library/LaunchDaemons/com.exsiem.agent.plist", join(dir, "com.exsiem.agent.plist"))
    .replaceAll("/etc/systemd/system/exsiem-agent.service", join(dir, "exsiem-agent.service"))
    .replaceAll("/usr/local/bin", join(dir, "usr-local-bin"));
  if (!out.includes("\nensure_node\n")) throw new Error("the install script no longer calls ensure_node on a line of its own");
  // The same for the install path: a folder under the temporary directory is
  // one anyone may write above, which install_path_is_trusted rightly refuses
  // (executed in the-unix-installer-publishes-whole-files-to-a-path-only-root-controls.test.ts).
  const pathCheck = 'install_path_is_trusted "$INSTALL_DIR" || exit 1';
  if (!out.includes(pathCheck)) throw new Error("the install script no longer checks its install path the way this fixture expects");
  return out.replace(pathCheck, ": # fixture: a temporary folder").replace("\nensure_node\n", "\nnode_is_trusted() { return 0; }\nensure_node\n");
}
const runProc = (cmd: string, args: string[], opts: { env?: Record<string, string>; cwd?: string; killWhen?: () => boolean; maxMs?: number } = {}) =>
  new Promise<{ out: string; code: number | null }>((resolve) => {
    const child = spawn(cmd, args, { cwd: opts.cwd, env: { ...process.env, ...opts.env }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => { out += d.toString(); });
    child.stderr.on("data", (d) => { out += d.toString(); });
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } }, opts.maxMs ?? 120_000);
    const poll = opts.killWhen ? setInterval(() => { if (opts.killWhen!()) { try { child.kill("SIGKILL"); } catch { /* gone */ } } }, 250) : null;
    child.on("close", (code) => { clearTimeout(timer); if (poll) clearInterval(poll); resolve({ out, code }); });
  });
async function install(body: string, args: string[] = [], pathDir = stubs, systemd = true) {
  const dir = join(work, `installed-${++n}`);
  mkdirSync(join(dir, "node", "bin"), { recursive: true });
  symlinkSync(process.execPath, join(dir, "node", "bin", "node"));
  const script = join(work, `installer-${n}.sh`);
  writeFileSync(script, relocate(body, dir));
  const r = await runProc(BASH, [script, ...args], { env: { PATH: `${pathDir}:${process.env.PATH}`, EXSIEM_SYSTEMD_MARKER_DIR: systemd ? SYSTEMD_ON : SYSTEMD_OFF } });
  const cfgFile = join(dir, "agent-config.json");
  let cfg: any = null;
  if (existsSync(cfgFile)) { try { cfg = JSON.parse(readFileSync(cfgFile, "utf8")); } catch { cfg = "INVALID JSON"; } }
  return { ...r, dir, cfg, caFile: join(dir, "server-ca.pem") };
}
const quiet = {
  HEARTBEAT_INTERVAL: "2", EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR: "1",
  ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false",
  ENABLE_NETWORK_MONITOR: "false", ENABLE_REMOTE_UPGRADE: "false", ENABLE_AUTO_UPGRADE: "false",
};
/** The installed agent, run as launchd/systemd run it: node exsiem-agent.js from its directory. */
async function agentRegisters(dir: string, siem: Siem, maxMs = 30_000) {
  const before = siem.seen.length;
  const registered = () => siem.seen.slice(before).some((l) => l.startsWith("POST /api/agents/register") && l.endsWith("auth=yes"));
  const r = await runProc(process.execPath, [join(dir, "exsiem-agent.js")], { cwd: dir, env: quiet, killWhen: registered, maxMs });
  return { registered: registered(), out: r.out, seen: siem.seen.slice(before) };
}
const gen = (os: "macos" | "linux", baseUrl: string, serverTrust: unknown, extra: Record<string, unknown> = {}) =>
  generateInstaller(os, { agentName: "gate", apiKey: KEY, baseUrl, serverTrust: serverTrust as never, ...extra }, []).body.toString("utf8");

const servers: Siem[] = [];
let pinTrust: Awaited<ReturnType<typeof resolveServerTrust>> | undefined;
try {
  // ───────────────────────── 1. the server decides, for these installers too
  console.log("\n1. the server resolves its certificate for the Mac, Linux and .deb downloads");
  const siem = await startSiem(selfsigned.cert, selfsigned.key); servers.push(siem);
  const anchor = await resolveServerTrust(siem.url, { env: {} });
  ok(anchor.mode === "anchor" && anchor.caPem && der(anchor.caPem).equals(der(selfsigned.cert)),
    `install.sh's self-signed certificate is the anchor (${anchor.mode}: ${anchor.summary})`);
  ok(!/Windows installers/.test(anchor.summary), "…and the summary no longer says only Windows installers carry it");
  // The download probes only an address that is this server on a port it
  // serves (EXSIEM-109-012); the stand-in is this server, on PORT.
  const portBefore = process.env.PORT;
  process.env.PORT = new URL(siem.url).port;
  for (const os of ["macos", "linux", "debian", "windows-exe"]) {
    const headers: Record<string, string> = {};
    const t = await installerTrustFor({ setHeader: (k: string, v: string) => { headers[k] = v; } }, os, siem.url);
    ok(t?.mode === "anchor" && /^anchor; /.test(headers["X-ExSIEM-Installer-Trust"] ?? ""), `${os}: the download resolves the certificate and says so in X-ExSIEM-Installer-Trust`);
  }
  if (portBefore === undefined) delete process.env.PORT; else process.env.PORT = portBefore;
  ok(["macos", "linux", "debian"].every((o) => (TRUST_CARRYING_INSTALLER_VARIANTS as string[]).includes(o)), "the shared list the page and the server read names macos, linux and debian");

  // ───────────────────────── 2. each script installs, and its agent connects
  console.log("\n2. against install.sh's self-signed server, each script installs and the agent it installed connects");
  for (const [label, body, args, systemd] of [
    ["macOS .command", gen("macos", siem.url, anchor), [], true],
    ["Linux .sh", gen("linux", siem.url, anchor), [], true],
    ["Linux one-liner (install-agent.sh)", gen("linux", siem.url, anchor, { bootstrap: true, apiKey: undefined }), ["--api-key", KEY], false],
  ] as Array<[string, string, string[], boolean]>) {
    const logBefore = existsSync(join(work, "service.log")) ? readFileSync(join(work, "service.log"), "utf8").length : 0;
    const r = await install(body, args, stubs, systemd);
    ok(r.code === 0, `${label}: installs (exit ${r.code}) — ${tail(r.out, 1)}`);
    if (label.startsWith("Linux")) {
      const calls = existsSync(join(work, "service.log")) ? readFileSync(join(work, "service.log"), "utf8").slice(logBefore) : "";
      if (systemd) {
        ok(existsSync(join(r.dir, "exsiem-agent.service"))
          && ["daemon-reload", "enable exsiem-agent", "restart exsiem-agent"].every((c) => calls.includes(`systemctl ${c}`))
          && (calls.match(/systemctl is-active exsiem-agent/g) ?? []).length >= 2
          && /installed and running/.test(r.out),
          `${label}: with systemd, the unit is written, enabled and restarted, and the install waits through "activating" until systemd reports active`);
      } else {
        ok(!calls.includes("systemctl") && /the service was not started \(no systemd\)/.test(r.out),
          `${label}: without systemd, nothing is started and the install says so`);
      }
    }
    const pem = existsSync(r.caFile) ? pemCertificates(readFileSync(r.caFile, "utf8")) : [];
    ok(pem.length > 50 && der(pem[0]).equals(der(selfsigned.cert)),
      `${label}: server-ca.pem holds the server's certificate first, then Node's roots (${pem.length} certificates)`);
    ok(r.cfg && r.cfg.serverCaPath === r.caFile && r.cfg.tlsVerify === true && !r.cfg.serverFingerprint,
      `${label}: agent-config.json is valid JSON pointing serverCaPath at it, verification on (${JSON.stringify(r.cfg && { serverCaPath: r.cfg.serverCaPath, tlsVerify: r.cfg.tlsVerify })})`);
    ok(existsSync(join(r.dir, "exsiem-agent.js")) && existsSync(join(r.dir, "exsiem-keypin.js")), `${label}: every agent file arrived over verified TLS`);
    const a = await agentRegisters(r.dir, siem);
    ok(a.registered, `${label}: the INSTALLED AGENT registers over verified TLS (saw: ${a.seen.slice(0, 3).join(", ") || "nothing"})`);
  }
  {
    // What every Mac and Linux installer wrote before: verification on, nothing carried.
    const dirOld = join(work, "installed-before"); mkdirSync(dirOld);
    for (const f of ["exsiem-agent.js", "exsiem-keypin.js"]) writeFileSync(join(dirOld, f), readFileSync(join(ROOT, "agent", f)));
    const r = await install(gen("macos", siem.url, anchor));
    for (const f of readFileSync(join(ROOT, "server", "agentInstaller.ts"), "utf8").match(/exsiem-[a-z0-9-]+\.js/g) ?? []) {
      if (existsSync(join(r.dir, f))) writeFileSync(join(dirOld, f), readFileSync(join(r.dir, f)));
    }
    writeFileSync(join(dirOld, "agent-config.json"), JSON.stringify({ url: siem.url, apiKey: KEY, tlsVerify: true }));
    const old = await agentRegisters(dirOld, siem, 10_000);
    ok(!old.registered, "the config the scripts USED to write (tlsVerify, nothing carried) never registers — the defect, end to end");
    const none = await install(gen("macos", siem.url, undefined));
    ok(none.code !== 0 && !existsSync(join(none.dir, "agent-config.json")),
      `…and a script carrying nothing stops at its first download, as every one did (exit ${none.code})`);
    ok(/certificate was not accepted/.test(none.out) && /AGENT_SERVER_CA_FILE/.test(none.out),
      `…now saying what to set on the server rather than leaving curl's message last (${tail(none.out, 2)})`);
  }

  // ───────────────────────── 3. another certificate under the same names
  console.log("\n3. a different certificate under the same names is refused");
  {
    const fake = await startSiem(impostor.cert, impostor.key); servers.push(fake);
    const r = await install(gen("linux", fake.url, anchor));
    ok(r.code !== 0 && !r.cfg, `an installer carrying the real certificate refuses an impostor (exit ${r.code}) and installs nothing`);
    ok(/certificate was not accepted/.test(r.out) && /download the installer again/.test(r.out), `…and says what to do (${tail(r.out, 2)})`);
    ok(!fake.seen.some((l) => l.includes("/downloads/agent/")), "…before a single request reached it");
  }

  // ───────────────────────── 4. the name-mismatch pin
  console.log("\n4. a self-signed certificate that does not name the address is pinned");
  {
    const alias = await startSiem(aliasOnly.cert, aliasOnly.key); servers.push(alias);
    _resetServerTrustCache();
    const pin = await resolveServerTrust(alias.url, { env: {} });
    pinTrust = pin;
    const spkiOf = (pem: string) => createHash("sha256").update(new X509Certificate(pem).publicKey.export({ type: "spki", format: "der" })).digest("base64");
    ok(pin.mode === "pin" && pin.fingerprint === sha256(der(aliasOnly.cert)) && pin.spki === spkiOf(aliasOnly.cert),
      `the server pins it — the certificate's sha256 for the agent, its key's sha256 for curl (${pin.mode})`);
    for (const os of ["macos", "linux"] as const) {
      const r = await install(gen(os, alias.url, pin));
      ok(r.code === 0 && r.cfg?.serverFingerprint === pin.fingerprint && r.cfg?.tlsVerify === false && !r.cfg?.serverCaPath && !existsSync(r.caFile),
        `${os}: installs with the pin — serverFingerprint, tlsVerify off (the agent checks a pin only then), no CA file (exit ${r.code})`);
      const a = await agentRegisters(r.dir, alias);
      ok(a.registered, `${os}: the installed agent registers through the pin (saw: ${a.seen.slice(0, 3).join(", ") || "nothing"})`);
    }
    const fake = await startSiem(aliasImpostor.cert, aliasImpostor.key); servers.push(fake);
    const r = await install(gen("macos", fake.url, pin));
    ok(r.code !== 0 && !r.cfg && /certificate was not accepted/.test(r.out),
      `a different key under the same name fails the pin (curl exit 90) and installs nothing (exit ${r.code}: ${tail(r.out, 1)})`);
    ok(!fake.seen.some((l) => l.includes("/downloads/agent/")), "…before a single request reached it");
    ok(shellTrust({ mode: "pin", fingerprint: pin.fingerprint } as never).mode === "none",
      "a pin without the key hash is not carried at all — the agent would connect while the script's downloads could not");
  }

  // ───────────────────────── 5. a private CA, http, and wget
  console.log("\n5. a private CA, plain http, and a Linux host without curl");
  {
    const priv = await startSiem(leaf.cert, leaf.key); servers.push(priv);
    _resetServerTrustCache();
    const t = await resolveServerTrust(priv.url, { env: {} });
    const r = await install(gen("linux", priv.url, t));
    const pem = existsSync(r.caFile) ? pemCertificates(readFileSync(r.caFile, "utf8")) : [];
    ok(t.mode === "anchor" && r.code === 0 && pem.length > 0 && der(pem[0]).equals(der(root)),
      `a private CA's ROOT is carried (never the leaf) and the install succeeds (exit ${r.code})`);
    ok((await agentRegisters(r.dir, priv)).registered, "…and its agent registers");

    const http = gen("linux", "http://127.0.0.1:9", anchor);
    ok(/EXSIEM_TRUST="anchor"/.test(http) && /case "\$EXSIEM_URL" in https:\/\/\*\) ;; \*\) EXSIEM_TRUST="none"/.test(http),
      "over http the script drops the certificate at run time — the URL in force decides, as it already did for tlsVerify");

    if (IS_MAC) console.log("  (the wget path is Linux-only)");
    else if (!has("wget")) notVerified("the wget path (wget is not installed)");
    else {
      // A PATH with every tool the script uses except curl.
      const nocurl = join(work, "no-curl"); mkdirSync(nocurl);
      // sleep, date, sha256sum/shasum and openssl joined the list when the
      // installer started verifying downloads and reading systemd's state back;
      // without them this case exited 127 on any host where systemd is present.
      for (const t2 of ["bash", "sh", "cat", "rm", "mkdir", "mktemp", "chmod", "sed", "cut", "awk", "stat", "tar", "uname", "wget", "env", "head", "tr", "grep",
        "sleep", "date", "sha256sum", "shasum", "openssl",
        // mv and dirname: the files are staged and renamed into place.
        "mv", "dirname"]) {
        try { symlinkSync(execFileSync("sh", ["-c", `command -v ${t2}`], { encoding: "utf8" }).trim(), join(nocurl, t2)); } catch { /* not needed everywhere */ }
      }
      for (const t2 of ["systemctl", "id", "chown"]) symlinkSync(join(stubs, t2), join(nocurl, t2));
      const dir = join(work, `installed-${++n}`);
      mkdirSync(join(dir, "node", "bin"), { recursive: true });
      symlinkSync(process.execPath, join(dir, "node", "bin", "node"));
      writeFileSync(join(work, "wget.sh"), relocate(gen("linux", siem.url, anchor), dir));
      const w = await runProc(join(nocurl, "bash"), [join(work, "wget.sh")], { env: { PATH: nocurl, EXSIEM_SYSTEMD_MARKER_DIR: SYSTEMD_ON } });
      const cfg = existsSync(join(dir, "agent-config.json")) ? JSON.parse(readFileSync(join(dir, "agent-config.json"), "utf8")) : null;
      ok(w.code === 0 && cfg?.serverCaPath === join(dir, "server-ca.pem"), `with wget and no curl the install holds wget to the certificate too (exit ${w.code}: ${tail(w.out, 4)})`);
      const dir2 = join(work, `installed-${++n}`);
      mkdirSync(join(dir2, "node", "bin"), { recursive: true });
      symlinkSync(process.execPath, join(dir2, "node", "bin", "node"));
      const imp = await startSiem(impostor.cert, impostor.key); servers.push(imp);
      writeFileSync(join(work, "wget2.sh"), relocate(gen("linux", imp.url, anchor), dir2));
      const w2 = await runProc(join(nocurl, "bash"), [join(work, "wget2.sh")], { env: { PATH: nocurl, EXSIEM_SYSTEMD_MARKER_DIR: SYSTEMD_ON } });
      ok(w2.code !== 0 && /certificate was not accepted at \S+ \(exit 60\)/.test(w2.out), `…and wget's refusal (its exit 5) is explained as a certificate refusal (${tail(w2.out, 4)})`);
    }
  }

  // ───────────────────────── 6. the .deb
  console.log("\n6. the .deb carries the same, built on the server");
  {
    const runtime = ["exsiem-agent.js"].map((name) => ({ name, content: readFileSync(join(ROOT, "agent", name)) }));
    const deb = (t: unknown) => generateInstaller("debian", { agentName: "gate", apiKey: KEY, baseUrl: siem.url, serverTrust: t as never }, runtime).body;
    if (!has("ar") || !has("tar")) notVerified("the .deb contents (ar is not installed)");
    else {
      const unpack = (buf: Buffer, name: string) => {
        const d = join(work, name); mkdirSync(d);
        writeFileSync(join(d, "x.deb"), buf);
        execFileSync("sh", ["-c", `ar p x.deb data.tar.gz | tar -xzf -`], { cwd: d });
        return d;
      };
      const d = unpack(deb(anchor), "deb-anchor");
      const cfg = JSON.parse(readFileSync(join(d, "opt/exsiem-agent/agent-config.json"), "utf8"));
      const caInDeb = join(d, "opt/exsiem-agent/server-ca.pem");
      const pem = existsSync(caInDeb) ? pemCertificates(readFileSync(caInDeb, "utf8")) : [];
      ok(cfg.serverCaPath === "/opt/exsiem-agent/server-ca.pem" && cfg.tlsVerify === true && pem.length > 50 && der(pem[0]).equals(der(selfsigned.cert)),
        `anchor: /opt/exsiem-agent/server-ca.pem (the certificate, then ${pem.length - 1} roots) and serverCaPath pointing at it`);
      const dp = unpack(deb(pinTrust), "deb-pin");
      const cfgP = JSON.parse(readFileSync(join(dp, "opt/exsiem-agent/agent-config.json"), "utf8"));
      ok(pinTrust?.mode === "pin" && cfgP.serverFingerprint === pinTrust.fingerprint && cfgP.tlsVerify === false && !existsSync(join(dp, "opt/exsiem-agent/server-ca.pem")),
        "pin: serverFingerprint with tlsVerify off, and no CA file");
      const dn = unpack(deb(undefined), "deb-none");
      const cfgN = JSON.parse(readFileSync(join(dn, "opt/exsiem-agent/agent-config.json"), "utf8"));
      ok(cfgN.tlsVerify === true && !cfgN.serverCaPath && !cfgN.serverFingerprint, "nothing carried: verification on against the public roots, as before");
    }
  }

  // ───────────────────────── 7. the wiring
  console.log("\n7. the one-liner, the Agents page, the Mac instructions and the docs");
  {
    _resetServerTrustCache();
    const configured = await bootstrapInstallerTrust("PUBLIC_BASE_URL", siem.url);
    const fromRequest = await Promise.all(["request", "dns-name", "interface", "override"].map((src) => bootstrapInstallerTrust(src, siem.url)));
    ok(configured?.mode === "anchor" && fromRequest.every((t) => t === undefined),
      "the unauthenticated one-liner carries the certificate for PUBLIC_BASE_URL and for no address taken from the request");
    const routes = readFileSync(join(ROOT, "server", "routes.ts"), "utf8");
    const route = routes.slice(routes.indexOf("app.get('/install-agent.sh'"), routes.indexOf("app.get('/install-agent.sh'") + 4000);
    ok(/bootstrap: true, baseUrl, serverTrust: await bootstrapInstallerTrust\(resolved\.source, baseUrl\)/.test(route),
      "…and GET /install-agent.sh asks it, with the source the address came from");
    const page = readFileSync(join(ROOT, "client", "src", "pages", "agents.tsx"), "utf8");
    ok(/TRUST_CARRYING_INSTALLER_VARIANTS\.includes\(opt\.os\) && installerCaps\.data\?\.serverTrust/.test(page),
      "the Agents page shows 'Server certificate: …' for every installer that carries it");
    const mac = AGENT_INSTALLER_OPTIONS.find((o) => o.os === "macos")!;
    const macScript = gen("macos", siem.url, anchor);
    ok(!/double-click/i.test(mac.blurb) && /Terminal/.test(mac.blurb) && /~\/Downloads\//.test(mac.installCmd),
      `the Mac option says Terminal, not double-click, with a command that finds the download (${mac.installCmd})`);
    ok(!/^# Double-click in Finder/m.test(macScript) && /data-testid="list-macos-steps"/.test(page), "…and so do the script's header and the dialog's Mac steps");
    const conf = readFileSync(join(ROOT, "docs", "CONFIGURATION.md"), "utf8");
    ok(/## Agents and the server's certificate/.test(conf) && /macOS/.test(conf.slice(conf.indexOf("## Agents and the server's certificate"), conf.indexOf("## Agents and the server's certificate") + 6000)),
      "docs/CONFIGURATION.md's certificate section covers the Mac and Linux installers");
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    ok(/#agents-and-the-servers-certificate/.test(readme) && !/#windows-agents-and-the-servers-certificate/.test(readme + readFileSync(join(ROOT, "DEPLOYMENT.md"), "utf8")),
      "README and DEPLOYMENT link the renamed section");
  }
} finally {
  for (const s of servers) await s.close().catch(() => { /* closed */ });
  rmSync(work, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-mac-or-linux-agent-reaches-a-self-signed-server: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`   - ${f}`); process.exit(1); }
process.exit(0);
