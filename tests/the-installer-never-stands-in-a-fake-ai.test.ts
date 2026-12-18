/** ExSIEM — release regression test. */
/**
 * The installer never stands a fake model in for a real one.
 *
 * With no cloud key in .env the installer started tools/mock-ai-server.js on
 * port 11435 and wrote OLLAMA_BASE_URL at it. That server answers every
 * investigation with canned text under the name "gpt-4o", so a fresh install
 * showed invented findings as analysis, and a host with a real Ollama on 11434
 * never used it. Found on the owner's own instance.
 *
 * Checked here: the installer and the SysV script no longer start it, nothing
 * probes its port, and the retirement that install.sh and exsiem-update both
 * run — executed for real against a scratch .env — removes it, frees the
 * setting, and leaves an operator's own choices alone.
 *
 *   npx tsx tests/the-installer-never-stands-in-a-fake-ai.test.ts
 */
import { readFileSync, writeFileSync, mkdtempSync, existsSync, chmodSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

const inst = read("install.sh");

console.log("\n── 1. nothing starts the stand-in or points the product at it ──");
ok(!/systemctl (enable|start)[^\n]*exsiem-mock-ai/.test(inst), "install.sh never enables or starts an exsiem-mock-ai service");
ok(!/cat > [^\n]*exsiem-mock-ai\.service/.test(inst), "…and never writes its unit file");
ok(!/nohup[^\n]*mock-ai-server\.js/.test(inst) && !/ExecStart=[^\n]*mock-ai-server/.test(inst), "…nor runs tools/mock-ai-server.js in the background (systemd or SysV)");
ok(!/s\|[^\n]*OLLAMA_BASE_URL=http:\/\/127\.0\.0\.1:11435\|/.test(inst) && !/OLLAMA_BASE_URL set to mock/.test(inst), "…nor writes OLLAMA_BASE_URL at port 11435");
ok(!/After=[^\n]*exsiem-mock-ai/.test(inst), "the ExSIEM service no longer orders itself after it");
ok(!/pre-configured with a local mock server/.test(inst) && !/use the built-in mock AI server/.test(inst), "no installer message offers a mock as the AI");
ok(/^\s+retire_mock_ai$/m.test(inst) && !/setup_mock_ai/.test(inst), "an install (and a re-run over an old one) retires it instead");
{
  // Generated the way an install generates it, then read: the retirement must be
  // IN exsiem-update, defined before it is called, and before the restart.
  const sandbox = mkdtempSync(join(tmpdir(), "exsiem-upd-"));
  let gen = "";
  try {
    execFileSync("bash", ["-c", 'set -euo pipefail; source "$1"; create_update_script >/dev/null 2>&1 || create_update_script', "_", join(root, "install.sh")],
      { env: { ...process.env, EXSIEM_HELPER_BIN_DIR: sandbox, EXSIEM_INSTALL_SOURCE_ONLY: "1" }, stdio: "pipe" });
  } catch (e: any) { gen = String(e?.stderr ?? e?.message ?? e).slice(0, 300); }
  const uPath = join(sandbox, "exsiem-update");
  const upd = existsSync(uPath) ? readFileSync(uPath, "utf8") : "";
  ok(upd.length > 5000, `the real exsiem-update was generated — ${gen || "no error"}`);
  let parses = false;
  try { execFileSync("bash", ["-n", uPath], { stdio: "pipe" }); parses = true; } catch { /* reported below */ }
  ok(parses, "…and it is valid bash");
  const def = upd.search(/^exsiem_retire_mock_ai \(\)\s*$/m), call = upd.indexOf('if exsiem_retire_mock_ai "$INSTALL_DIR/.env"; then'), restart = upd.indexOf('systemctl restart "$SERVICE"');
  ok(def > 0 && call > def && restart > call, "exsiem-update defines the retirement, runs it, and only then restarts the service");
  ok(!/declare -f/.test(upd.replace(/^#.*$/gm, "")), "…carrying the function itself, not a reference to an installer function it does not have");
  rmSync(sandbox, { recursive: true, force: true });
}
ok(!existsSync(join(root, "tools/mock-ai-server.js")), "the stand-in server is not shipped at all (removed 2026-12-18 on the owner's instruction)");
const disco = read("server/localAiDiscovery.ts");
ok(!/ports:\s*\[[^\]]*\b11435\b/.test(disco), "local AI discovery does not probe port 11435");

console.log("\n── 2. the retirement itself, run for real ──");
// The function as install.sh defines it — the same text exsiem-update is given.
let snippet = "exsiem_retire_mock_ai() { return 1; }";
try { snippet = execFileSync("bash", ["-c", 'source "$1" >/dev/null 2>&1; declare -f exsiem_retire_mock_ai', "_", join(root, "install.sh")], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }); } catch { /* reported next */ }
ok(/^exsiem_retire_mock_ai \(\)/.test(snippet) && snippet.length > 300, "the retirement is one function, shared by install.sh and exsiem-update");

function retire(a: { env: string; unit: boolean; pidfile?: boolean }): { env: string; rc: number; unitLeft: boolean; pidLeft: boolean; calls: string; fileLeft: boolean } {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-mockai-"));
  const bin = join(dir, "bin");
  execFileSync("mkdir", ["-p", bin]);
  const calls = join(dir, "calls.txt");
  // Stand-ins for the two system commands, so no real service or process is touched.
  writeFileSync(join(bin, "systemctl"), `#!/bin/bash\necho "systemctl $*" >> "${calls}"\n`);
  writeFileSync(join(bin, "pkill"), `#!/bin/bash\necho "pkill $*" >> "${calls}"\nexit 1\n`);
  chmodSync(join(bin, "systemctl"), 0o755); chmodSync(join(bin, "pkill"), 0o755);
  const env = join(dir, ".env"), unit = join(dir, "exsiem-mock-ai.service"), pidfile = join(dir, "mock.pid");
  writeFileSync(env, a.env);
  execFileSync("mkdir", ["-p", join(dir, "tools")]);
  writeFileSync(join(dir, "tools", "mock-ai-server.js"), "// left by an old install\n");
  if (a.unit) writeFileSync(unit, "[Unit]\n");
  if (a.pidfile) writeFileSync(pidfile, "not-a-pid\n");
  const script = join(dir, "run.sh");
  writeFileSync(script, `set -euo pipefail\n${snippet}\nrc=0; exsiem_retire_mock_ai "$1" || rc=$?\necho "rc=$rc"\n`);
  const out = execFileSync("bash", [script, env], {
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, EXSIEM_MOCK_AI_UNIT: unit, EXSIEM_MOCK_AI_PIDFILE: pidfile },
    encoding: "utf8",
  });
  const r = {
    env: readFileSync(env, "utf8"), rc: Number(/rc=(\d+)/.exec(out)?.[1] ?? -1),
    unitLeft: existsSync(unit), pidLeft: existsSync(pidfile), calls: existsSync(calls) ? readFileSync(calls, "utf8") : "",
    fileLeft: existsSync(join(dir, "tools", "mock-ai-server.js")),
  };
  rmSync(dir, { recursive: true, force: true });
  return r;
}

{
  const r = retire({ unit: true, env: "PORT=5000\nOLLAMA_BASE_URL=http://127.0.0.1:11435\nSESSION_SECRET=keep-me\n" });
  ok(r.rc === 0 && !r.unitLeft, "a host with the stand-in installed: its unit file is removed and the caller is told");
  ok(!r.fileLeft, "…and the stand-in's own file, left in the install directory by an old release, is removed");
  ok(/systemctl disable --now exsiem-mock-ai/.test(r.calls) && /systemctl daemon-reload/.test(r.calls), "…the service is stopped and disabled, and systemd re-reads its units");
  ok(!/^OLLAMA_BASE_URL=/m.test(r.env) && /^# OLLAMA_BASE_URL=http:\/\/localhost:11434$/m.test(r.env), "…and .env stops naming port 11435, so a real Ollama on 11434 is found");
  ok(/^PORT=5000$/m.test(r.env) && /^SESSION_SECRET=keep-me$/m.test(r.env), "…with every other setting left as it was");
}
for (const url of ["http://localhost:11435", "http://127.0.0.1:11435/", "http://127.0.0.1:11435/v1"]) {
  const r = retire({ unit: true, env: `OLLAMA_BASE_URL=${url}\n` });
  ok(!/^OLLAMA_BASE_URL=/m.test(r.env), `…whichever way it was written (${url})`);
}
{
  const r = retire({ unit: false, pidfile: true, env: "OLLAMA_BASE_URL=http://127.0.0.1:11435\n" });
  ok(r.rc === 0 && !r.pidLeft && !/^OLLAMA_BASE_URL=/m.test(r.env), "a host without systemd (pid file only) is retired the same way");
}
{
  const r = retire({ unit: true, env: "OLLAMA_BASE_URL=http://gpu-box:11434\n" });
  ok(r.rc === 0 && /^OLLAMA_BASE_URL=http:\/\/gpu-box:11434$/m.test(r.env), "an operator's own Ollama address is never rewritten");
  const other = retire({ unit: true, env: "OLLAMA_BASE_URL=http://10.0.0.9:11435\n" });
  ok(/^OLLAMA_BASE_URL=http:\/\/10\.0\.0\.9:11435$/m.test(other.env), "…nor a server on port 11435 of another machine");
}
{
  const r = retire({ unit: false, env: "OLLAMA_BASE_URL=http://127.0.0.1:11435\n" });
  ok(r.rc === 1 && /^OLLAMA_BASE_URL=http:\/\/127\.0\.0\.1:11435$/m.test(r.env) && !/systemctl/.test(r.calls),
    "with no stand-in on the host, nothing is touched: a local server of the operator's own on 11435 stays configured");
}

console.log("\n── 3. the documents say what an install does about AI ──");
for (const doc of ["README.md", "GETTING_STARTED.md"]) {
  const text = read(doc);
  ok(/installer sets up no (AI )?model/i.test(text), `${doc} says the installer sets up no model`);
}
ok(/exsiem-update[^\n]*removes[^\n]*(mock|stand-in)|(mock|stand-in)[^\n]*removed[^\n]*exsiem-update/i.test(read("README.md")), "README says an update removes the old stand-in");

console.log(`\n${failed === 0 ? "✅" : "❌"} the installer never stands in a fake AI: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
