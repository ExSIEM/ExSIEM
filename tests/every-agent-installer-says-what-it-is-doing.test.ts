/** ExSIEM — release regression test. */
/**
 * Every agent installer says what it is doing while it does it.
 *
 * On a real endpoint the Linux installer downloaded a Node runtime and twenty
 * agent files behind `curl -s` and printed nothing between "Node ready" and
 * "installed and started"; the PowerShell installer printed three lines in
 * total; the Windows executable went quiet for the folder hardening, the copy
 * and the task registration. An installer that is silent for a minute is
 * indistinguishable from one that has hung — "it looks like it just stalled
 * out and I can't tell what it is even doing" — and a window that closes at
 * the end leaves no record of what it did.
 *
 * Now every installer announces numbered steps, checks the server is there
 * before it writes anything, names each file as it fetches it, reports a long
 * download's progress, verifies the agent actually started, says how long it
 * all took — and writes the same lines to install.log beside the agent.
 *
 * The Linux and macOS scripts are RUN here, against stubs for the commands that
 * need root or a network (id, curl, systemctl, journalctl, launchctl, stat,
 * node), with the install paths relocated into a temp directory — so the gate
 * holds the scripts as bash executes them, not as they read. The PowerShell
 * script, the Windows executable's source and the .deb postinst are read; the
 * Windows lane (tests/agent-installer.test.ts) parses the PowerShell for real.
 *
 * Run: npx tsx tests/every-agent-installer-says-what-it-is-doing.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { spawnSync } from "child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { gunzipSync } from "zlib";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) { if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); } }
function section(t: string) { console.log(`\n${t}`); }
const tail = (s: string, n: number) => s.trim().split("\n").slice(-n).join(" | ");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

async function main() {
  const { generateInstaller, RUNTIME_JS, INSTALLED_JS, BOOTSTRAP_JS, AGENT_VERSION } = await import("../server/agentInstaller");
  const base = { agentName: "web-01", apiKey: "exs_gatekey", baseUrl: "https://siem.example.com" };
  const files = RUNTIME_JS.map((name: string) => ({ name, content: Buffer.from("x") }));
  const gen = (os: string, o: Record<string, unknown> = base) => generateInstaller(os as never, o as never, files as never).body.toString("utf8");
  const linux = gen("linux"), boot = gen("linux", { agentName: "fleet", bootstrap: true, baseUrl: base.baseUrl });
  const mac = gen("macos"), ps1 = gen("windows-ps1").replace(/^\uFEFF/, "");
  const sea = readFileSync(join(ROOT, "agent", "exsiem-agent-sea.js"), "utf8");

  const work = mkdtempSync(join(tmpdir(), "exsiem-installer-voice-"));
  try {
    // ── stubs for everything that needs root or a network ───────────────────
    const bin = join(work, "bin"); mkdirSync(bin);
    const stub = (name: string, body: string) => { writeFileSync(join(bin, name), body); chmodSync(join(bin, name), 0o755); };
    stub("id", '#!/bin/sh\n[ "$1" = "-u" ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n');
    // curl: writes a fixture body for the URLs an install asks for, records the
    // order it was asked in, and fails the health probe when told to.
    stub("curl", [
      "#!/usr/bin/env bash",
      'out=""; url=""',
      'while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; http*) url="$1"; shift ;; *) shift ;; esac; done',
      'echo "$url" >> "$EXSIEM_GATE_CURL_LOG"',
      'p="/${url#*://*/}"',
      'case "$p" in',
      '  /api/health) [ -n "${EXSIEM_GATE_FAIL_HEALTH:-}" ] && exit "$EXSIEM_GATE_FAIL_HEALTH"; printf \'{"status":"healthy"}\' > "$out" ;;',
      '  /downloads/agent/*) printf \'// stub %s\\n\' "$p" > "$out" ;;',
      "  *) exit 22 ;;",
      "esac",
      "",
    ].join("\n"));
    stub("systemctl", [
      "#!/bin/sh",
      'echo "systemctl $*" >> "$EXSIEM_GATE_SYSTEMCTL_LOG"',
      'case "$1" in',
      '  is-active) echo "${EXSIEM_GATE_ACTIVE:-active}"; [ "${EXSIEM_GATE_ACTIVE:-active}" = active ] && exit 0 || exit 3 ;;',
      "  *) exit 0 ;;",
      "esac",
      "",
    ].join("\n"));
    stub("journalctl", '#!/bin/sh\necho "[agent] registered with the server as web-01"\n');
    stub("launchctl", [
      "#!/bin/sh",
      'echo "launchctl $*" >> "$EXSIEM_GATE_LAUNCHCTL_LOG"',
      'case "$1" in list) printf "PID\\tStatus\\tLabel\\n1234\\t0\\tcom.exsiem.agent\\n" ;; esac',
      "exit 0",
      "",
    ].join("\n"));
    // Not root here (CI): giving the published files to root is answered "done".
    stub("chown", "#!/bin/sh\nexit 0\n");
    stub("stat", '#!/bin/sh\ncase "$*" in *%U*|*%Su*) echo root ;; *%a*|*%Lp*) echo 755 ;; *) exit 1 ;; esac\n');
    stub("node", '#!/bin/sh\ncase "$1" in -v) echo v22.12.0 ;; -e) echo "-----BEGIN CERTIFICATE-----" ;; esac\nexit 0\n');
    const sdDir = join(work, "run-systemd-system"); mkdirSync(sdDir);

    let n = 0;
    function run(script: string, env: Record<string, string>) {
      const id = `run${++n}`;
      const dir = join(work, id, "opt-exsiem-agent"); mkdirSync(join(work, id), { recursive: true });
      const unit = join(work, id, "exsiem-agent.service");
      const relocated = script
        .split('INSTALL_DIR="/opt/exsiem-agent"').join(`INSTALL_DIR="${dir}"`)
        .split("/etc/systemd/system/exsiem-agent.service").join(unit)
        .split("/Library/LaunchDaemons/com.exsiem.agent.plist").join(join(dir, "com.exsiem.agent.plist"))
        // The launcher too: it was written to the REAL /usr/local/bin/exsiem-console
        // of whoever ran this as root.
        .split("/usr/local/bin").join(join(work, id, "usr-local-bin"));
      if (relocated === script) throw new Error("the install directory could not be relocated — the script no longer sets INSTALL_DIR the way this harness expects");
      const file = join(work, id, "install.sh"); writeFileSync(file, relocated);
      const logs = { curl: join(work, id, "curl.log"), systemctl: join(work, id, "systemctl.log"), launchctl: join(work, id, "launchctl.log") };
      const r = spawnSync("bash", [file], {
        encoding: "utf8", timeout: 180_000,
        env: {
          PATH: `${bin}:/usr/bin:/bin:/usr/sbin:/sbin`, HOME: work, LC_ALL: "C",
          EXSIEM_GATE_CURL_LOG: logs.curl, EXSIEM_GATE_SYSTEMCTL_LOG: logs.systemctl, EXSIEM_GATE_LAUNCHCTL_LOG: logs.launchctl,
          EXSIEM_SYSTEMD_MARKER_DIR: sdDir, ...env,
        },
      });
      const read = (p: string) => existsSync(p) ? readFileSync(p, "utf8") : "";
      return { code: r.status ?? -1, out: `${r.stdout ?? ""}${r.stderr ?? ""}`, dir, unit, curl: read(logs.curl).trim().split("\n").filter(Boolean), launchctl: read(logs.launchctl) };
    }

    // ── 1. Linux, run for real ──────────────────────────────────────────────
    section("1. the Linux installer, run against stubs: every step announced, every file named, verified at the end");
    const a = run(linux, {});
    ok(a.code === 0, `exits 0 (${tail(a.out, 1)})`);
    for (let i = 1; i <= 6; i++) ok(new RegExp(`^\\[${i}/6\\] `, "m").test(a.out), `step ${i}/6 is announced`);
    ok(/\[2\/6\] Checking the connection to https:\/\/siem\.example\.com/.test(a.out) && /reached/.test(a.out), "the connection is checked, and reported reached");
    ok(a.curl[0] === "https://siem.example.com/api/health", `the server is probed BEFORE anything is downloaded (first request: ${a.curl[0]})`);
    ok(/\[3\/6\] Node\.js runtime/.test(a.out) && /found .*node v22\.12\.0.*using it/.test(a.out), "the Node step says which Node it found and that it is using it");
    // Since AGT-07 (2.1403.0) the installer also fetches the bootstrap the service runs,
    // so the count is INSTALLED_JS (bootstrap + runtime), and every file of it is named.
    const named = INSTALLED_JS.filter((f: string) => new RegExp(`\\[\\s*\\d+/${INSTALLED_JS.length}\\] ${f.replace(/\./g, "\\.")}`).test(a.out));
    ok(named.length === INSTALLED_JS.length && INSTALLED_JS.includes(BOOTSTRAP_JS) && RUNTIME_JS.every((f: string) => INSTALLED_JS.includes(f)),
      `every one of the ${INSTALLED_JS.length} agent files (bootstrap + runtime) is named as it is downloaded (${named.length} named)`);
    ok(/wrote .*agent-config\.json/.test(a.out) && /wrote .*exsiem-agent\.service/.test(a.out), "the config and the unit are named as they are written");
    ok(/\[6\/6\] Starting the agent/.test(a.out) && /systemd: active \(running\) after \d+s/.test(a.out), "the start is verified against systemd, not assumed");
    ok(/registered with the server as web-01/.test(a.out), "the agent's own first log lines are shown");
    ok(new RegExp(`DONE — ExSIEM agent ${AGENT_VERSION.replace(/\./g, "\\.")} installed and running \\(\\d+s\\)`).test(a.out), "it ends with DONE, the version and how long it took");
    const cfg = existsSync(join(a.dir, "agent-config.json")) ? JSON.parse(readFileSync(join(a.dir, "agent-config.json"), "utf8")) : null;
    ok(cfg?.url === base.baseUrl && cfg?.apiKey === base.apiKey, "…and the config it wrote carries the server and the key");
    // The unit starts the agent through its rollback bootstrap (AGT-07), which loads exsiem-agent.js.
    ok(existsSync(a.unit) && /ExecStart=.*exsiem-boot\.js\s*$/m.test(readFileSync(a.unit, "utf8"))
      && existsSync(join(a.dir, "exsiem-boot.js")) && existsSync(join(a.dir, "exsiem-agent.js")), "…and the unit it wrote starts the agent (through exsiem-boot.js, both installed)");
    const log = existsSync(join(a.dir, "install.log")) ? readFileSync(join(a.dir, "install.log"), "utf8") : "";
    ok(/\[1\/6\]/.test(log) && /\[6\/6\]/.test(log) && /DONE/.test(log), "everything it said is also in install.log beside the agent");
    ok(!/exs_gatekey/.test(a.out) && !/exs_gatekey/.test(log), "the credential is never printed or logged");

    section("2. a server that cannot be reached is named, before anything is written");
    const b = run(linux, { EXSIEM_GATE_FAIL_HEALTH: "7" });
    ok(b.code !== 0, `exits non-zero (${b.code})`);
    ok(/Nothing accepted a connection at siem\.example\.com port 443/.test(b.out) && /From this machine:\s+curl -vk/.test(b.out),
      "curl's 'connection refused' is translated into what it means, with what to check from here and on the server");
    ok(/FAILED at step 2\/6/.test(b.out), "the failure footer names the step it died at");
    ok(b.curl.length === 1, `nothing else was downloaded (${b.curl.length} request)`);
    ok(!existsSync(join(b.dir, "agent-config.json")) && !existsSync(b.unit), "no config or unit was written");

    section("3. an agent that does not come up is reported as not running, not congratulated");
    const c = run(linux, { EXSIEM_GATE_ACTIVE: "inactive" });
    ok(c.code !== 0, `exits non-zero (${c.code})`);
    ok(/INSTALLED, but the agent is NOT running/.test(c.out) && /systemctl status exsiem-agent/.test(c.out), "it says the agent is not running and how to diagnose");
    ok(!/DONE/.test(c.out), "…and never says DONE");

    section("4. the fleet (bootstrap) script speaks the same way");
    ok(/step "Checking this machine"/.test(boot) && /step "Starting the agent"/.test(boot) && /with_progress/.test(boot), "the credential-free install-agent.sh carries the same steps");

    // ── 5. macOS, run for real ──────────────────────────────────────────────
    section("5. the macOS installer, run against stubs");
    const m = run(mac, {});
    ok(m.code === 0, `exits 0 (${tail(m.out, 1)})`);
    for (let i = 1; i <= 6; i++) ok(new RegExp(`^\\[${i}/6\\] `, "m").test(m.out), `step ${i}/6 is announced`);
    ok(/\[5\/6\] Configuring and registering the launchd daemon/.test(m.out) && /wrote .*com\.exsiem\.agent\.plist/.test(m.out), "the launchd plist is named as it is written");
    ok(/launchctl load/.test(m.launchctl) && /running as pid 1234/.test(m.out), "the start is verified against launchctl, which reported a pid");
    ok(new RegExp(`DONE — ExSIEM agent ${AGENT_VERSION.replace(/\./g, "\\.")} installed`).test(m.out), "it ends with DONE and the version");
    ok(existsSync(join(m.dir, "install.log")), "…and leaves install.log beside the agent");

    // ── 6. PowerShell, read ─────────────────────────────────────────────────
    section("6. the PowerShell installer announces the same steps, probes first, verifies the task, and logs");
    for (const s of ['Step "Checking this machine"', 'Step "Checking the connection to $ExsiemUrl"', 'Step "Securing the install folder', 'Step "Node.js runtime"',
                     'Step "Downloading the agent (', 'Step "Configuring and registering the scheduled task"', 'Step "Starting the agent"']) {
      ok(ps1.includes(s), `announces ${s.replace(/^Step /, "")}`);
    }
    ok(ps1.indexOf('Step "Checking the connection to') < ps1.indexOf("\nInitialize-SecureInstallDir $InstallDir"), "the server is probed BEFORE the first write");
    ok(/Invoke-WebRequest -UseBasicParsing -Uri "\$ExsiemUrl\/api\/health"/.test(ps1), "…with a health request the server answers unauthenticated");
    ok(/IsInRole\(\[Security\.Principal\.WindowsBuiltInRole\]::Administrator\)/.test(ps1), "an un-elevated PowerShell is refused up front, with the reason");
    ok(/Note \("\[" \+ \$ExsiemI \+ "\/" \+ \$ExsiemFiles\.Count \+ "\] " \+ \$f\)/.test(ps1), "each agent file is named as it is downloaded");
    ok(/-eq "Running"/.test(ps1) && /DONE - ExSIEM agent/.test(ps1) && /INSTALLED, but the scheduled task is not running/.test(ps1), "the task's state is read back; DONE only when it is Running");
    ok(/function Write-InstallLog/.test(ps1) && /install\.log/.test(ps1) && /^trap \{/m.test(ps1), "a trap writes install.log on failure too, naming the step");
    ok(!/[–—‘’“”]/.test(ps1), "and it is still ASCII-dash, ASCII-quote PowerShell 5.1 text");

    // ── 7. the Windows executable, read ─────────────────────────────────────
    section("7. the Windows executable's installer announces its steps and reports while it waits");
    ok(/const STEPS = 7/.test(sea) && /say\(`\[\$\{stepN\}\/\$\{STEPS\}\] \$\{title\}`\)/.test(sea), "a numbered step helper exists");
    for (const t of ["Checking this machine", "Checking the connection to", "Preparing the install folder", "Copying the agent", "Writing configuration and registering the scheduled task", "Starting the agent", "Confirming with ExSIEM"]) {
      ok(sea.includes(`step(\`${t}`) || sea.includes(`step("${t}`), `step: ${t}`);
    }
    ok(/confirmRunning\(20000, /.test(sea) && /still waiting/.test(sea), "the 20-second wait for the task reports progress instead of going quiet");
    ok(/DONE — this endpoint is installed and talking to ExSIEM \(ExSIEM agent \$\{version\}, \$\{secs\(\)\}s\)/.test(sea), "it ends with DONE, the version and how long it took");

    // ── 8. the .deb ─────────────────────────────────────────────────────────
    section("8. the Debian package's postinst narrates its activation");
    // The .deb is an ar archive; the postinst rides in control.tar.gz. Read it
    // the way dpkg would, not as a byte soup: a gzip'd member cannot be grepped.
    const deb = generateInstaller("debian" as never, base as never, files as never).body;
    let postinst = "";
    for (let at = 8; at + 60 <= deb.length;) {
      const name = deb.subarray(at, at + 16).toString("ascii").trim();
      const size = parseInt(deb.subarray(at + 48, at + 58).toString("ascii").trim(), 10);
      const data = deb.subarray(at + 60, at + 60 + size);
      if (name === "control.tar.gz") postinst = gunzipSync(data).toString("utf8");
      at += 60 + size + (size % 2);
    }
    ok(postinst.length > 0, "control.tar.gz was found in the package");
    ok(/ExSIEM agent: files unpacked to \/opt\/exsiem-agent/.test(postinst) && /ExSIEM agent: wrote \/etc\/systemd\/system\/exsiem-agent\.service/.test(postinst)
       && /ExSIEM agent: enabling and starting the service/.test(postinst), "postinst says what it unpacked, what it wrote, and when it starts the service");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
}

main().catch((e) => { console.error(e); process.exit(1); });
