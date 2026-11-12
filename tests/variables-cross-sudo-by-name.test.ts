/** ExSIEM — release regression test. */
/**
 * Variables cross sudo by name, never by `sudo -E`.
 *
 * ubuntu-latest became Ubuntu 26.04, whose `sudo` is sudo-rs, and sudo-rs
 * ignores `-E` ("preserving the entire environment is not supported, '-E' is
 * ignored"). Two things relied on it:
 *
 *   - CI's ubuntu-agent-e2e lane ran `sudo -E env "PATH=$PATH" npx tsx …`.
 *     DATABASE_URL never arrived; the test printed its usage line and exited 2
 *     (dispatch run 43120354015, 2026-11-11).
 *   - The product told users to do the same. install-agent.sh's --help said
 *     "Use `sudo -E` so they survive the sudo boundary", and DEPLOYMENT.md's
 *     cloud-init / Ansible line piped the script into `sudo -E bash`. On the
 *     current Ubuntu LTS the enrollment token is dropped and the installer
 *     stops with "No credential supplied." — then prints the same advice.
 *
 * The fix names each variable: `sudo env VAR="$VAR" …`, which classic sudo and
 * sudo-rs both honour. This gate runs DEPLOYMENT.md's documented command against
 * the real generated install-agent.sh under every sudo this host has (CI's
 * typecheck-and-tests runs on 26.04, so there it is sudo-rs), and refuses any
 * workflow or script that goes back to `-E`.
 *
 * Run: npx tsx tests/variables-cross-sudo-by-name.test.ts
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateInstaller } from "../server/agentInstaller";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const note = (m: string) => console.log(`  · ${m}`);
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

/** A line of shell or YAML that is a comment, so it runs nothing. */
const isComment = (line: string) => /^\s*(#|\/\/|\*)/.test(line);
/** sudo told to keep the whole environment: -E (alone or in a cluster such as -HE) or a bare --preserve-env. */
const PRESERVE_ALL = /\bsudo(?:-rs)?\s+(?:-[A-Za-z]*E[A-Za-z]*\b|--preserve-env(?!=))/;

console.log("\n1. nothing CI or an install runs keeps the environment across sudo with -E");
{
  const files = [
    ...readdirSync(join(ROOT, ".github/workflows")).filter((f) => /\.ya?ml$/.test(f)).map((f) => `.github/workflows/${f}`),
    ...spawnSync("git", ["ls-files", "*.sh"], { cwd: ROOT, encoding: "utf8" }).stdout.split("\n").filter(Boolean),
  ];
  ok(files.length > 10, `${files.length} workflow and shell files scanned`);
  const offenders: string[] = [];
  for (const f of files) {
    read(f).split("\n").forEach((line, i) => {
      if (!isComment(line) && PRESERVE_ALL.test(line)) offenders.push(`${f}:${i + 1}: ${line.trim().slice(0, 100)}`);
    });
  }
  ok(offenders.length === 0, offenders.length === 0
    ? "no workflow step or shell script runs `sudo -E` / a bare `--preserve-env`"
    : `these keep the environment with -E, which sudo-rs ignores — name each variable with \`sudo env VAR="$VAR" …\`:\n      ${offenders.join("\n      ")}`);

  const ci = read(".github/workflows/ci.yml");
  const laneLine = ci.split("\n").find((l) => !isComment(l) && /tests\/ubuntu-agent-end-to-end\.test\.ts/.test(l)) ?? "";
  ok(/\bsudo\b/.test(laneLine) && /"DATABASE_URL=\$DATABASE_URL"/.test(laneLine) && !PRESERVE_ALL.test(laneLine),
    `the ubuntu-agent-e2e lane passes DATABASE_URL across sudo by name (${laneLine.trim().slice(0, 90) || "line not found"})`);
}

console.log("\n2. what users are told");
{
  const installer = generateInstaller("linux", { agentName: "fleet", bootstrap: true, baseUrl: "https://siem.example.com" }, []).body as string;
  const usage = /cat >&2 <<'USAGE'\n([\s\S]*?)\nUSAGE/.exec(installer)?.[1] ?? "";
  ok(usage.includes("EXSIEM_ENROLL_TOKEN"), "install-agent.sh's --help covers the environment-variable path");
  ok(/sudo env EXSIEM_ENROLL_TOKEN="\$EXSIEM_ENROLL_TOKEN"/.test(usage), "…and shows passing the token across sudo by name");
  ok(!/Use `sudo -E`/.test(usage), "…and no longer tells the user `sudo -E` is enough");

  const deployment = read("DEPLOYMENT.md");
  const envLine = deployment.split("\n").find((l) => /install-agent\.sh" \| sudo/.test(l)) ?? "";
  ok(envLine !== "", "DEPLOYMENT.md documents the cloud-init / Ansible pipeline");
  ok(!PRESERVE_ALL.test(envLine), `…without \`sudo -E\` (${envLine.trim().slice(0, 100)})`);

  const readme = read("README.md");
  ok(/`sudo env EXSIEM_ENROLL_TOKEN="\$EXSIEM_ENROLL_TOKEN" bash`/.test(readme), "README's agent section says how the token crosses sudo");
}

console.log("\n3. DEPLOYMENT.md's command, run for real against the generated install-agent.sh");
{
  const deployment = read("DEPLOYMENT.md");
  // The part after the pipe: what curl's output is fed into.
  const documented = /install-agent\.sh" \| (sudo [^']+)'/.exec(deployment)?.[1] ?? "";
  ok(documented !== "", `the documented sudo command is extracted (${documented || "not found"})`);

  const dir = mkdtempSync(join(tmpdir(), "exsiem-sudo-"));
  const script = join(dir, "install-agent.sh");
  writeFileSync(script, generateInstaller("linux", { agentName: "fleet", bootstrap: true, baseUrl: "https://siem.example.com" }, []).body as string);

  /**
   * Feed the script to `cmd` the way curl would, with a token and a URL the
   * script refuses (ftp://). It then stops at its first check after reading the
   * credential, before it touches the host: "--url must start with http"
   * means the token arrived; "No credential supplied." means sudo dropped it.
   */
  const run = (cmd: string) => {
    const r = spawnSync("bash", ["-c", `cat "$SCRIPT" | ${cmd}`], {
      encoding: "utf8", timeout: 30_000,
      env: { ...process.env, SCRIPT: script, EXSIEM_ENROLL_TOKEN: "exse_gate_not_a_real_token", EXSIEM_URL: "ftp://gate.invalid" },
    });
    return `${r.stdout ?? ""}${r.stderr ?? ""}`;
  };
  const tokenArrived = (out: string) => /--url must start with http/.test(out) && !/No credential supplied/.test(out);

  // Every sudo on this host that runs without a password.
  const flavours: Array<{ label: string; bin: string }> = [];
  for (const bin of ["sudo", "sudo-rs"]) {
    if (spawnSync(bin, ["-n", "true"], { timeout: 10_000 }).status !== 0) continue;
    // sudo-rs 0.2.x prints its version on stderr, classic sudo on stdout.
    const vr = spawnSync(bin, ["--version"], { encoding: "utf8" });
    const v = `${vr.stdout ?? ""}\n${vr.stderr ?? ""}`.split("\n").find((l) => l.trim()) ?? bin;
    const label = /sudo-rs/i.test(v) ? `sudo-rs (${v.trim()})` : `classic sudo (${v.trim()})`;
    if (!flavours.some((f) => f.label === label)) flavours.push({ label, bin });
  }
  if (flavours.length === 0) note("no passwordless sudo on this host — the live run is skipped (CI's runner has one)");

  for (const { label, bin } of flavours) {
    const cmd = documented.replace(/^sudo\b/, bin);
    const out = run(cmd);
    ok(tokenArrived(out), `under ${label}: the documented command delivers the token (${out.trim().split("\n").filter(Boolean).pop()?.slice(0, 90)})`);
    if (/sudo-rs/.test(label)) {
      // Pin that the hazard is real where the gate claims it is: the old line drops the token.
      const old = run(`${bin} -E bash`);
      ok(/No credential supplied/.test(old), `under ${label}: the old \`sudo -E bash\` line drops it — the hazard this gate exists for`);
    }
  }
  if (!flavours.some((f) => /sudo-rs/.test(f.label))) note("no sudo-rs here — the case that broke is exercised where `sudo` is sudo-rs (CI's Ubuntu 26.04 runner)");
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} variables cross sudo by name: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
