/**
 * A Debian install that did not start the agent must not report success.
 *
 * WHAT WAS WRONG (EX27-002). The generated DEBIAN/postinst ran
 *
 *     systemctl daemon-reload || true
 *     systemctl enable exsiem-agent || true
 *     systemctl restart exsiem-agent || true
 *     exit 0
 *
 * so every activation step could fail and dpkg still reported a clean install.
 * The operator is then holding a package apt calls installed, a fleet console
 * with no agent in it, and nothing anywhere saying the two disagree. For a
 * security agent that is the worst possible shape of failure, because the gap
 * looks exactly like coverage: telemetry is assumed to be flowing from a host
 * that is sending nothing.
 *
 * WHAT THIS ASSERTS. Not the text of the script — the BEHAVIOUR of the shipped
 * postinst, executed against a stubbed systemctl, across the four cases that
 * matter:
 *
 *   1. systemd present, every call fails            → non-zero, and says so
 *   2. no systemd at all (container, chroot, WSL)   → zero; installing files is
 *                                                     legitimate there
 *   3. every call returns 0 but the unit is dead    → non-zero. "restart
 *                                                     succeeded" and "the agent
 *                                                     is running" are different
 *                                                     claims, and only the
 *                                                     second one matters
 *   4. healthy systemd                              → zero
 *
 * Case 3 is the one a shell-text review would miss, and case 2 is what stops the
 * fix from breaking container installs.
 *
 * Requires dpkg-deb and tar; skips cleanly without them.
 */

import { execFileSync, spawnSync } from "child_process";
import { mkdtempSync, writeFileSync, rmSync, mkdirSync, existsSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { join, resolve } from "path";
import { generateInstaller, RUNTIME_JS, RUNTIME_POLICY } from "../server/agentInstaller";

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

function have(bin: string): boolean {
  return spawnSync("sh", ["-c", `command -v ${bin}`], { stdio: "ignore" }).status === 0;
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  .deb postinst failure semantics");
  console.log("═══════════════════════════════════════════════════════════");

  if (!have("dpkg-deb") || !have("tar")) {
    console.log("⚠️  dpkg-deb/tar not available — skipping.");
    return;
  }

  const dir = mkdtempSync(join(tmpdir(), "exsiem-postinst-"));
  try {
    // Build the real .deb the server would hand a customer.
    const agentDir = resolve(process.cwd(), "agent");
    const runtimeFiles: any[] = [];
    for (const name of [...RUNTIME_JS, RUNTIME_POLICY]) {
      const p = resolve(agentDir, name);
      if (existsSync(p)) runtimeFiles.push({ name, content: readFileSync(p) });
    }
    const built = generateInstaller("debian", {
      agentName: "postinst-probe",
      apiKey: "ak_test_" + "c".repeat(32),
      baseUrl: "https://siem.example.test",
    }, runtimeFiles);
    const debPath = join(dir, "agent.deb");
    writeFileSync(debPath, built.body);

    // Extract the postinst the package actually carries.
    const ctrl = execFileSync("sh", ["-c",
      `dpkg-deb --ctrl-tarfile ${JSON.stringify(debPath)} | tar -xO ./postinst`],
      { encoding: "buffer", maxBuffer: 8 << 20 });
    const postinst = join(dir, "postinst.sh");

    // The script writes into /opt/exsiem-agent and /etc/systemd/system. It is run
    // from a copy in which those two prefixes point into a sandbox root, so the
    // test needs no privileges and never touches the real host. It used to run
    // the script as extracted: as root that wrote the real
    // /etc/systemd/system/exsiem-agent.service and left it there, and without
    // root it could not create /opt/exsiem-agent and failed before reaching the
    // activation block it exists to test (release report on 2.1406.0).
    const root = join(dir, "root");
    const original = ctrl.toString("utf8");
    const HOST_PREFIXES = ["/etc/systemd/system", "/opt/exsiem-agent"];
    let sandboxed = original;
    for (const prefix of HOST_PREFIXES) sandboxed = sandboxed.split(prefix).join(join(root, prefix));
    writeFileSync(postinst, sandboxed);
    ok(HOST_PREFIXES.every((x) => original.includes(x)), "the packaged postinst still writes to the two paths the sandbox remaps");
    // Every other absolute path it WRITES to would escape the sandbox: there must be none.
    const writes = [...sandboxed.matchAll(/(?:^|\s)(?:>>?|tee(?: -a)?|mkdir -p|install [^\n]*?|cp [^\n]*?|touch|chmod [^\s]+|chown [^\s]+)\s+("?)(\/[^\s"';|&)]+)/gm)].map((m) => m[2])
      .filter((x) => !x.startsWith(root) && !x.startsWith("/dev/"));
    ok(writes.length === 0, `the sandboxed copy writes nowhere outside its root  [${writes.slice(0, 3).join(", ")}]`);
    const unitOnHostBefore = existsSync("/etc/systemd/system/exsiem-agent.service");
    mkdirSync(join(root, "opt", "exsiem-agent"), { recursive: true });
    mkdirSync(join(root, "etc", "systemd", "system"), { recursive: true });
    mkdirSync(join(root, "run", "systemd"), { recursive: true });
    const bin = join(dir, "bin");
    mkdirSync(bin, { recursive: true });

    /** Run the postinst with a stubbed systemctl and a chosen sd_booted() state. */
    function run(stub: string, systemdBooted: boolean): { code: number; out: string } {
      writeFileSync(join(bin, "systemctl"), stub, { mode: 0o755 });
      const sdDir = join(root, "run", "systemd", "system");
      if (systemdBooted) mkdirSync(sdDir, { recursive: true });
      else rmSync(sdDir, { recursive: true, force: true });
      // fakeroot-free sandbox: the script's absolute paths are remapped by
      // running it with a wrapper that prefixes the sandbox root.
      const r = spawnSync("sh", [postinst], {
        env: {
          ...process.env,
          PATH: `${bin}:${process.env.PATH}`,
          // B41 P4-01: the script's sd_booted() check reads this injectable
          // marker (default /run/systemd/system in real installs), so BOTH
          // branches are faithfully simulated on any host — the no-systemd
          // case previously could not be tested on a systemd host because the
          // real /run/systemd/system pre-existed and could not be removed.
          EXSIEM_SYSTEMD_MARKER_DIR: sdDir,
        },
        encoding: "utf8",
        timeout: 60_000,
      });
      return { code: r.status ?? -1, out: String(r.stdout ?? "") + String(r.stderr ?? "") };
    }


    const ALL_FAIL = "#!/bin/sh\nexit 1\n";
    const ALL_OK = "#!/bin/sh\nexit 0\n";
    // Commands report success; the unit is nonetheless not running. systemd's
    // is-active uses exit 3 for inactive/dead.
    const LIES = "#!/bin/sh\ncase \"$1\" in\n  is-active) exit 3 ;;\n  *) exit 0 ;;\nesac\n";

    try {
      {
        const r = run(ALL_FAIL, true);
        ok(r.code !== 0,
          `systemd present and every systemctl call fails → non-zero (got ${r.code})`);
        ok(/INSTALL INCOMPLETE/.test(r.out),
          "…and the operator is told the install is incomplete, not congratulated");
      }

      {
        const r = run(LIES, true);
        ok(r.code !== 0,
          `commands return 0 but the unit is not active → non-zero (got ${r.code})`);
        ok(/not active/.test(r.out),
          "…and it names the reason: the unit is not active, so no telemetry is being sent");
      }

      {
        const r = run(ALL_OK, true);
        ok(r.code === 0, `healthy systemd → zero (got ${r.code})`);
      }

      {
        // Containers and chroots have no systemd. Installing the files there is
        // legitimate and must not fail the package — but it must SAY the agent
        // was not started, rather than implying it was. run(…, false) removes
        // the injected marker dir, so this branch is exercised faithfully even
        // on a systemd host (B41 P4-01).
        const r = run(ALL_FAIL, false);
        ok(r.code === 0, `no systemd (container/chroot) → zero (got ${r.code})`);
        ok(/NOT started/.test(r.out),
          "…and it states plainly that the agent was not started");
      }
      ok(existsSync(join(root, "etc", "systemd", "system", "exsiem-agent.service")), "the unit file was written — inside the sandbox");
      ok(existsSync("/etc/systemd/system/exsiem-agent.service") === unitOnHostBefore, "and the host's /etc/systemd/system is as it was");
    } finally { /* the sandbox is removed with `dir` below */ }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  postinst failure semantics: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    console.log("\nA package that reports success while the agent is not running");
    console.log("makes an unmonitored host look monitored.");
    process.exit(1);
  }
  console.log("\n✅ the package tells the truth about whether the agent is running.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
