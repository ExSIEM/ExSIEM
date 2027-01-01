/** ExSIEM — release regression test. */
/**
 * The Unix install scripts put the agent on a path only root controls, and
 * replace its files whole.
 *
 * The Linux and macOS install scripts:
 *   - checked that the install folder was not itself a link, and nothing
 *     about the folders above it or the sca-policies entry inside it — the
 *     `chown 0:0 … sca-policies` that follows went through a link left there;
 *   - downloaded each runtime file straight over the files of the agent that
 *     was still running, so a download that failed part-way left a mixture of
 *     versions under a live service;
 *   - emptied agent-config.json and then filled it, so a reinstall interrupted
 *     in between left an agent with no address and no key;
 *   - died (set -e, pipefail) when a Node already on the machine could not
 *     print its version, before trying the private copy.
 *
 * The shipped lines are cut from the generated scripts and run for real:
 *   1. install_path_is_trusted;
 *   2. the download: staged, then the service stopped, then each file renamed
 *      into place — and nothing touched when a download fails;
 *   3. the configuration file;
 *   4. a Node whose -v fails.
 *
 *   npx tsx tests/the-unix-installer-publishes-whole-files-to-a-path-only-root-controls.test.ts
 */
process.env.SESSION_SECRET ||= "unix-installer-publication-gate-0123456789";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateInstaller, INSTALLED_JS } from "../server/agentInstaller";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; failures.push(m); console.log(`  ✗ FAIL: ${m}`); } };
if (process.platform === "win32") { console.log("⚠️  POSIX shell scripts — not run on Windows."); process.exit(0); }

const OPTS = { agentName: "pub-probe", apiKey: "ak_test_" + "e".repeat(32), baseUrl: "https://siem.example.test" } as any;
const scripts = { Linux: generateInstaller("linux", OPTS, []).body.toString("utf8"), macOS: generateInstaller("macos", OPTS, []).body.toString("utf8") };
const cut = (text: string, from: string, to: string, what: string) => {
  const a = text.indexOf(from), b = text.indexOf(to, a);
  if (a < 0 || b < 0) throw new Error(`the generated script no longer has ${what} where this test cuts it`);
  return text.slice(a, b);
};
const T = mkdtempSync(join(tmpdir(), "exsiem-unix-pub-"));
const bash = (script: string, env: Record<string, string> = {}) => spawnSync("bash", ["-c", script], { encoding: "utf8", timeout: 60_000, env: { PATH: process.env.PATH ?? "", HOME: T, ...env } });
/** Commands on PATH ahead of the real ones. */
function stubs(name: string, files: Record<string, string>) {
  const bin = join(T, name); mkdirSync(bin, { recursive: true });
  for (const [n, body] of Object.entries(files)) { writeFileSync(join(bin, n), `#!/bin/sh\n${body}\n`); chmodSync(join(bin, n), 0o755); }
  return `${bin}:${process.env.PATH}`;
}
// "Everything asked about belongs to root, 0755": what stat says on a real /opt.
const STAT_ROOT = 'case "$*" in *%U*|*%Su*) echo root ;; *%a*|*%Lp*) echo 755 ;; *) exit 1 ;; esac';

for (const [name, text] of Object.entries(scripts)) {
  // ── 1. the install path ─────────────────────────────────────────────────────
  console.log(`\n${name} 1. the install path`);
  const pathFns = cut(text, "# Owned by root and neither group- nor world-writable", "# The install directory first", "the install-path check");
  ok(/\ninstall_path_is_trusted "\$INSTALL_DIR" \|\| exit 1\nmkdir -p "\$INSTALL_DIR\/sca-policies"\nchown 0:0/.test(text), "the script checks the path before it creates or chowns anything in it");
  const judge = (dir: string, PATH?: string) => { const r = bash(`${pathFns}\ninstall_path_is_trusted ${JSON.stringify(dir)} && echo TRUSTED || echo REFUSED`, PATH ? { PATH } : {}); return { verdict: r.stdout.trim(), why: r.stderr.trim() }; };
  const rootStat = stubs(`stat-${name}`, { stat: STAT_ROOT });
  const base = join(T, `path-${name}`); mkdirSync(base);
  const plain = join(base, "opt-exsiem-agent"); mkdirSync(plain);
  ok(judge(plain, rootStat).verdict === "TRUSTED", "control: a folder whose parents are root's alone is accepted");
  ok(judge(join(base, "not-there-yet", "agent"), rootStat).verdict === "TRUSTED", "…and so is one that does not exist yet, judged by the folder it will be created in");
  const here = judge(plain);
  ok(here.verdict === "REFUSED" && /is not owned by root or can be written by other accounts/.test(here.why), `a folder under one that other accounts may write (${tmpdir()}) is refused (${here.why.slice(0, 80)}…)`);
  const linked = join(base, "linked"); symlinkSync(plain, linked);
  ok(judge(linked, rootStat).verdict === "REFUSED" && /is a symbolic link/.test(judge(linked, rootStat).why), "an install folder that is a link is refused");
  const afile = join(base, "afile"); writeFileSync(afile, "");
  ok(judge(afile, rootStat).verdict === "REFUSED" && /is not a folder/.test(judge(afile, rootStat).why), "a file at that name is refused");
  const withLink = join(base, "with-link"); mkdirSync(withLink);
  const elsewhere = join(base, "elsewhere"); mkdirSync(elsewhere);
  symlinkSync(elsewhere, join(withLink, "sca-policies"));
  const sca = judge(withLink, rootStat);
  ok(sca.verdict === "REFUSED" && /sca-policies is a link or a file/.test(sca.why), "a link left at sca-policies is refused before the chown that would follow it");

  // ── 2. the download ─────────────────────────────────────────────────────────
  console.log(`\n${name} 2. the agent's files`);
  const dl = cut(text, 'STAGE="$INSTALL_DIR/.incoming"', '\nnote "all ', "the download block");
  const files = INSTALLED_JS as string[];
  const setup = (id: string) => {
    const dir = join(T, `${name}-${id}`); mkdirSync(join(dir, "sca-policies"), { recursive: true });
    for (const f of files) writeFileSync(join(dir, f), "OLD");
    return dir;
  };
  // DL: the server's copy of each file is "NEW <name>"; FAIL_AT names one that cannot be fetched.
  const harness = (dir: string, log: string, failAt: string) => `set -euo pipefail
note() { echo "note: $*"; }; say() { echo "say: $*"; }
explain_tls() { echo tls; }; explain_unreachable() { echo unreachable; }
INSTALL_DIR=${JSON.stringify(dir)}; EXSIEM_URL=https://siem.example.test; HAS_SYSTEMD=1
DL() { case "$1" in */${failAt || "no-such-file"}) return 22 ;; *sca-policies/*) return 22 ;; esac; printf 'NEW %s' "\${1##*/}" > "$2"; }
${dl}
echo PUBLISHED`;
  const svc = (log: string, active: boolean, dir: string) => stubs(`svc-${name}-${active}-${Math.random().toString(36).slice(2, 8)}`, {
    // What the first runtime file held at the moment the service was stopped.
    systemctl: `echo "systemctl $* [${files[0]}=$(cat ${JSON.stringify(join(dir, files[0]))} 2>/dev/null)]" >> ${JSON.stringify(log)}; case "$1" in is-active) exit ${active ? 0 : 3} ;; esac`,
    launchctl: `echo "launchctl $* [${files[0]}=$(cat ${JSON.stringify(join(dir, files[0]))} 2>/dev/null)]" >> ${JSON.stringify(log)}`,
    chown: "exit 0",
  });
  const calls = (log: string) => (existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : []);
  const stopRe = name === "Linux" ? /^systemctl stop exsiem-agent/ : /^launchctl unload/;

  {
    const dir = setup("fails"), log = join(T, `${name}-fails.log`);
    const r = bash(harness(dir, log, files[4]), { PATH: svc(log, true, dir) });
    ok(r.status === 1 && !/PUBLISHED/.test(r.stdout), `a download that fails at file 5 of ${files.length} stops the install (exit ${r.status})`);
    ok(files.every((f) => readFileSync(join(dir, f), "utf8") === "OLD"), "…and every file of the installed agent is still the one it was — no mixture of versions");
    ok(!calls(log).some((l) => stopRe.test(l)), "…the running agent was not stopped");
    ok(!existsSync(join(dir, ".incoming")), "…and nothing half-fetched is left behind");
  }
  {
    const dir = setup("ok"), log = join(T, `${name}-ok.log`);
    const victim = join(T, `${name}-victim`); writeFileSync(victim, "untouched");
    rmSync(join(dir, files[1])); symlinkSync(victim, join(dir, files[1]));          // a link left at a runtime file's name
    rmSync(join(dir, files[2])); mkdirSync(join(dir, files[2]));                    // a folder left at another
    if (name === "macOS") { /* the plist the quiesce step looks for lives at a fixed path; only its absence is checked below */ }
    const r = bash(harness(dir, log, ""), { PATH: svc(log, true, dir) });
    ok(r.status === 0 && /PUBLISHED/.test(r.stdout), `with every file fetched the block completes (exit ${r.status} ${r.stderr.slice(0, 200)})`);
    ok(files.every((f) => readFileSync(join(dir, f), "utf8") === `NEW ${f}` && lstatSync(join(dir, f)).isFile() && (lstatSync(join(dir, f)).mode & 0o777) === 0o644), `all ${files.length} files are the new ones, regular files, 0644`);
    ok(readFileSync(victim, "utf8") === "untouched", "a link left at a file's name was replaced, not written through");
    ok(!existsSync(join(dir, ".incoming")) && readdirSync(dir).filter((n) => n.startsWith(".")).length === 0, "the staging folder is gone");
    if (name === "Linux") {
      const stop = calls(log).find((l) => stopRe.test(l));
      ok(!!stop && stop.includes(`[${files[0]}=OLD]`), `the running agent was stopped while its files were still the old ones, before any was replaced (${stop})`);
      const idle = setup("idle"), idleLog = join(T, `${name}-idle.log`);
      bash(harness(idle, idleLog, ""), { PATH: svc(idleLog, false, idle) });
      ok(!calls(idleLog).some((l) => stopRe.test(l)), "an agent that is not running is not stopped");
    } else {
      ok(/if \[ -f \/Library\/LaunchDaemons\/com\.exsiem\.agent\.plist \]; then\n\s*launchctl unload \/Library\/LaunchDaemons\/com\.exsiem\.agent\.plist/.test(dl) && dl.indexOf("launchctl unload") < dl.indexOf("publish_file \"$f\""),
        "the launchd daemon is unloaded before any file is replaced (source order; launchd is not present here)");
    }
  }

  // ── 3. the configuration ────────────────────────────────────────────────────
  console.log(`\n${name} 3. agent-config.json`);
  {
    const block = cut(text, 'CONFIG_NEW="$INSTALL_DIR/.agent-config.json.new"', '\nnote "wrote $INSTALL_DIR/agent-config.json', "the configuration block");
    const dir = join(T, `${name}-config`); mkdirSync(dir);
    writeFileSync(join(dir, "agent-config.json"), '{"url":"https://old.example","apiKey":"old"}');
    const vars = `umask 022; INSTALL_DIR=${JSON.stringify(dir)}; EXSIEM_URL=https://siem.example.test; EXSIEM_CREDENTIAL=ak_test_x; CRED_KIND=apiKey; TLS_VERIFY=true; TRUST_JSON=\n`;
    // The rename refused: the old configuration must still be whole.
    const stuck = bash(`set -e\n${vars}${block}`, { PATH: stubs(`mv-${name}`, { mv: "exit 1" }) });
    ok(stuck.status !== 0 && readFileSync(join(dir, "agent-config.json"), "utf8") === '{"url":"https://old.example","apiKey":"old"}', "until the new file is complete and renamed, the old configuration is intact");
    const done = bash(`set -e\n${vars}${block}`);
    let cfg: any = null; try { cfg = JSON.parse(readFileSync(join(dir, "agent-config.json"), "utf8")); } catch { /* reported below */ }
    ok(done.status === 0 && cfg?.url === "https://siem.example.test" && (lstatSync(join(dir, "agent-config.json")).mode & 0o077) === 0 && !existsSync(join(dir, ".agent-config.json.new")),
      `the new configuration is put in place whole, readable by its owner only (${done.stderr.trim().slice(0, 120)})`);
  }

  // ── 4. a Node that cannot print its version ─────────────────────────────────
  console.log(`\n${name} 4. a Node already on the machine that does not work`);
  {
    const section = cut(text, 'NODE_BIN=""\n', "\nensure_node\n", "the Node section");
    const PATH = stubs(`node-${name}`, { stat: STAT_ROOT, node: "exit 1" });
    const inst = join(T, `${name}-nodeinst`); mkdirSync(inst);
    const r = bash(`set -euo pipefail
note() { echo "note: $*"; }; say() { echo "say: $*"; }
INSTALL_DIR=${JSON.stringify(inst)}; EXSIEM_URL=https://siem.example.test
DL() { return 1; }; PUB_DL() { return 1; }; with_progress() { echo "REACHED-DOWNLOAD"; return 1; }
${name === "macOS" ? 'uname() { case "${1:-}" in -m) echo arm64 ;; *) echo Darwin ;; esac; }' : ""}
${section}
ensure_node`, { PATH });
    ok(/REACHED-DOWNLOAD/.test(r.stdout), `a trusted node whose -v fails no longer ends the install: it goes on to the private copy (${(r.stdout + r.stderr).trim().split("\n").slice(-2).join(" | ").slice(0, 200)})`);
  }
}

rmSync(T, { recursive: true, force: true });
console.log(`\n${failed ? "❌" : "✅"} the Unix installer publishes whole files to a path only root controls: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
process.exit(0);
