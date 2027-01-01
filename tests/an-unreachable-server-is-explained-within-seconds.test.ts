/** ExSIEM — release regression test. */
/**
 * An endpoint that cannot reach the server is told so within seconds, and told
 * what to check.
 *
 * A beta tester ran the Linux installer on a machine that could not reach the
 * server's port 443. curl waited out the kernel's own retries and printed:
 *
 *   curl: (28) Failed to connect to 192.168.1.133 port 443 after 135629 ms: Couldn't connect to server
 *   Could not download exsiem-agent.js from https://192.168.1.133 (exit 28).
 *
 * Two minutes and a quarter, then nothing about why or what to do. The shell
 * installers (Linux .sh, the Linux one-liner, macOS .command) share one
 * download helper; it now gives up after EXSIEM_CONNECT_TIMEOUT seconds (15 by
 * default) and, for a refused connection, a silence and a name that does not
 * resolve, says which it was, what to check from the endpoint and on the
 * server, and that --url re-points the same file.
 *
 * Each case runs the real generated Linux installer (paths moved into a scratch
 * directory, systemctl stubbed) against an address that fails that way.
 *
 * Usage: npx tsx tests/an-unreachable-server-is-explained-within-seconds.test.ts
 */
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import net from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
process.env.SESSION_SECRET ||= "unreachable-server-gate-session-secret-0123456789";
const { generateInstaller } = await import("../server/agentInstaller");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const work = mkdtempSync(join(ROOT, ".unreachable-gate-"));
const stubs = join(work, "stubs"); mkdirSync(stubs);
writeFileSync(join(stubs, "systemctl"), `#!/bin/sh\nexit 0\n`); chmodSync(join(stubs, "systemctl"), 0o755);
const realId = execFileSync("sh", ["-c", "command -v id"], { encoding: "utf8" }).trim();
writeFileSync(join(stubs, "id"), `#!/bin/sh\n[ "$1" = "-u" ] && { echo 0; exit 0; }\nexec ${realId} "$@"\n`); chmodSync(join(stubs, "id"), 0o755);

// The proxy a CI runner or sandbox sets must not answer for the address under test.
const NO_PROXY_ENV: Record<string, string> = {};
for (const k of ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy"]) NO_PROXY_ENV[k] = "";

const gen = (os: "linux" | "macos", extra: Record<string, unknown> = {}) =>
  generateInstaller(os, { agentName: "gate", apiKey: "exs_gate", baseUrl: "https://192.0.2.10", serverTrust: undefined as never, ...extra }, []).body.toString("utf8");

let n = 0;
function run(body: string, args: string[], env: Record<string, string> = {}, pathDir = `${stubs}:${process.env.PATH}`, bash = "bash") {
  const dir = join(work, `inst-${++n}`);
  mkdirSync(join(dir, "node", "bin"), { recursive: true });
  symlinkSync(process.execPath, join(dir, "node", "bin", "node"));
  const script = join(work, `installer-${n}.sh`);
  // The install-path check is answered "yes": a folder under the temporary
  // directory is one anyone may write above, which it rightly refuses — before
  // the server is ever probed (executed in
  // the-unix-installer-publishes-whole-files-to-a-path-only-root-controls.test.ts).
  const pathCheck = 'install_path_is_trusted "$INSTALL_DIR" || exit 1';
  if (!body.includes(pathCheck)) throw new Error("the install script no longer checks its install path the way this fixture expects");
  writeFileSync(script, body.replace(pathCheck, ": # fixture: a temporary folder").replaceAll("/opt/exsiem-agent", dir).replaceAll("/etc/systemd/system/exsiem-agent.service", join(dir, "exsiem-agent.service")));
  const t0 = Date.now();
  const r = spawnSync(bash, [script, ...args], { env: { ...process.env, ...NO_PROXY_ENV, PATH: pathDir, ...env }, encoding: "utf8", timeout: 120_000 });
  return { code: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}`, ms: Date.now() - t0 };
}
const guidance = (out: string) =>
  /--url https:\/\/<that address>/.test(out) && /curl -vk --connect-timeout 5 \S+\/api\/health/.test(out) && /ss -ltnp/.test(out) && /ufw status/.test(out);

// A listener that takes the connection and never says a word — what a dropped
// SYN looks like from curl's side once the connect timeout covers the TLS handshake.
const silent = net.createServer(() => { /* never answer */ });
await new Promise<void>((r) => silent.listen(0, "127.0.0.1", () => r()));
const silentPort = (silent.address() as net.AddressInfo).port;
// A port nothing listens on.
const closedPort = await new Promise<number>((r) => { const s = net.createServer(); s.listen(0, "127.0.0.1", () => { const p = (s.address() as net.AddressInfo).port; s.close(() => r(p)); }); });

try {
  console.log("\n1. every shell installer's downloads are bounded by EXSIEM_CONNECT_TIMEOUT (15 s by default)");
  for (const [label, body] of [["Linux .sh", gen("linux")], ["Linux one-liner", gen("linux", { bootstrap: true, apiKey: undefined })], ["macOS .command", gen("macos")]] as const) {
    const dl = body.slice(body.indexOf("DL() {"), body.indexOf("explain_unreachable() {"));
    const curls = dl.match(/curl -fsSL[^\n]*/g) ?? [];
    const wgets = dl.match(/wget -q[^\n]*/g) ?? [];
    ok(/EXSIEM_CONNECT_TIMEOUT="\$\{EXSIEM_CONNECT_TIMEOUT:-15\}"/.test(body), `${label}: the timeout defaults to 15 s and can be changed from the environment`);
    ok(curls.length >= 4 && curls.every((c) => c.includes('--connect-timeout "$EXSIEM_CONNECT_TIMEOUT"')), `${label}: every curl the downloads run carries --connect-timeout (${curls.length})`);
    ok(wgets.every((w) => w.includes('--timeout="$EXSIEM_CONNECT_TIMEOUT"')), `${label}: …and every wget a --timeout (${wgets.length})`);
    ok(/6\|7\|28\|200\) echo "Could not download \$f from \$EXSIEM_URL\." >&2; explain_unreachable "\$rc" ;;/.test(body), `${label}: a refused, silent or unresolvable server is explained, not left as an exit code`);
    ok(body.indexOf("explain_unreachable() {") < body.indexOf('explain_unreachable "$rc"'), `${label}: …by a function defined before it is used`);
  }

  console.log("\n2. the Linux installer against a server that answers nothing: stops at the timeout and says why");
  {
    const r = run(gen("linux"), ["--url", `https://127.0.0.1:${silentPort}`], { EXSIEM_CONNECT_TIMEOUT: "2" });
    ok(r.code !== 0, `the install fails (exit ${r.code})`);
    ok(r.ms < 15_000, `…after ${(r.ms / 1000).toFixed(1)} s, not curl's two minutes (EXSIEM_CONNECT_TIMEOUT=2)`);
    ok(new RegExp(`Nothing answered at 127\\.0\\.0\\.1 port ${silentPort} within 2 s`).test(r.out), "it says nothing answered, at which host and port, within how long");
    ok(/usually a firewall dropping port/.test(r.out), "…and what that usually means");
    ok(guidance(r.out), "…and what to check from here and on the server, and that --url re-points the file");
  }

  console.log("\n3. a refused connection and a name that does not resolve");
  {
    const r = run(gen("linux"), ["--url", `https://127.0.0.1:${closedPort}`]);
    ok(r.code !== 0 && new RegExp(`Nothing accepted a connection at 127\\.0\\.0\\.1 port ${closedPort}`).test(r.out) && guidance(r.out),
      `refused: named as refused, with the checks (exit ${r.code})`);
    const d = run(gen("linux"), ["--url", "https://exsiem-gate.invalid"]);
    ok(d.code !== 0 && /This machine cannot resolve exsiem-gate\.invalid/.test(d.out) && /listening on 443\?/.test(d.out) && guidance(d.out),
      `unresolvable: named as a name that does not resolve, port 443 implied by https (exit ${d.code})`);
    const b = run(gen("linux", { bootstrap: true, apiKey: undefined }), ["--api-key", "exs_gate", "--url", `https://127.0.0.1:${closedPort}`]);
    ok(b.code !== 0 && /Nothing accepted a connection/.test(b.out) && guidance(b.out), `the one-liner explains it the same way (exit ${b.code})`);
  }

  console.log("\n4. a Linux host without curl: wget is bounded too, and its network failure is explained");
  {
    const nocurl = join(work, "nocurl"); mkdirSync(nocurl);
    for (const t of ["bash", "sh", "cat", "rm", "mkdir", "mktemp", "chmod", "chown", "sed", "cut", "awk", "stat", "tar", "uname", "wget", "env", "head", "tr", "grep", "dirname", "basename", "ln", "cp", "mv", "printf", "date", "sleep"]) {
      try { symlinkSync(execFileSync("sh", ["-c", `command -v ${t}`], { encoding: "utf8" }).trim(), join(nocurl, t)); } catch { /* not needed everywhere */ }
    }
    for (const t of ["systemctl", "id"]) symlinkSync(join(stubs, t), join(nocurl, t));
    const r = run(gen("linux"), ["--url", `https://127.0.0.1:${silentPort}`], { EXSIEM_CONNECT_TIMEOUT: "2" }, nocurl, join(nocurl, "bash"));
    ok(r.code !== 0 && r.ms < 20_000, `wget gives up too (exit ${r.code}, ${(r.ms / 1000).toFixed(1)} s)`);
    ok(new RegExp(`Could not reach 127\\.0\\.0\\.1 port ${silentPort} .*refused, timed out after 2 s, or not resolvable`).test(r.out) && guidance(r.out),
      "…and says it could not reach the server, with the checks");
  }

  console.log("\n5. documented, and run by CI");
  const conf = readFileSync(join(ROOT, "docs", "CONFIGURATION.md"), "utf8");
  ok(/EXSIEM_CONNECT_TIMEOUT=<seconds>/.test(conf) && /15 seconds/.test(conf), "docs/CONFIGURATION.md names EXSIEM_CONNECT_TIMEOUT and the 15-second default");
  ok(/stop\s+within 15 seconds/.test(readFileSync(join(ROOT, "README.md"), "utf8")), "README's Linux install line says so");
  ok(/run: npx tsx tests\/an-unreachable-server-is-explained-within-seconds\.test\.ts/.test(readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8")), "ci.yml runs this gate");
} finally {
  silent.close();
  rmSync(work, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} an-unreachable-server-is-explained-within-seconds: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`   - ${f}`); process.exit(1); }
process.exit(0);
