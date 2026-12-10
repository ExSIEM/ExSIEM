/**
 * A bare-metal install chooses its transport before it touches the host, and
 * never calls plain HTTP production.
 *
 * Without --tls-cert/--tls-key, install.sh wrote COOKIE_SECURE=false, emitted
 * an HTTP-only nginx site, opened the whole 'Nginx Full' profile in ufw (443
 * included, with nothing listening), bound the app to 0.0.0.0 beside nginx and
 * printed http://<ip> as the address to use — a default install that served
 * the first admin's password, every session cookie, every API key and every
 * log record to whoever shares the network (audit H-03). Plain HTTP is still
 * possible for a lab, but it is now a stated choice, and nothing that prints
 * an http:// address calls it production.
 *
 * This gate drives install.sh's REAL functions — sourced, main() guarded — in
 * a child that has no controlling terminal (spawn detached) and /dev/null on
 * stdin, which is what a pipe, CI or cloud-init looks like:
 *   1. select_transport_policy: no choice → exit 1 naming the three options,
 *      host untouched; each flag → the matching mode; contradictions refused;
 *      ingest/database untouched.
 *   2. main(): the decision sits after the mode is known and before the first
 *      host mutation (offline_preflight / update_system / tune_os).
 *   3. install_nginx: 'Nginx HTTP' for plaintext, 'Nginx Full' otherwise, and
 *      what was opened is recorded for uninstall.sh.
 *   4. create_env_config, run for real into a sandbox: HOST=127.0.0.1 and
 *      TRUSTED_PROXY_HOPS=1 for standalone, 0.0.0.0/1 for a manager (its
 *      ingest nodes dial the port), 0.0.0.0/0 for an ingest node (no proxy),
 *      COOKIE_SECURE following the transport, and both keys preserved on a
 *      re-run.
 *   5. display_summary, run for real: a plaintext install labels every
 *      http:// address and leads its reminders with what it is; a TLS install
 *      prints https:// and never a network http:// address at all.
 *
 * Red-proof: delete `select_transport_policy` from main (2 fails), change
 * 'Nginx HTTP' back to 'Nginx Full' (1 fail), drop HOST from the standalone
 * template (2 fails), or remove the PLAINTEXT label from the Web UI line
 * (2 fails).
 *
 * Run: npx tsx tests/installer-transport-policy.test.ts
 */
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const INSTALL_SH = join(ROOT, "install.sh");
const src = readFileSync(INSTALL_SH, "utf8");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };
const body = (fn: string): string => (src.match(new RegExp(`^${fn}\\(\\) \\{\\n([\\s\\S]*?)^\\}`, "m")) || ["", ""])[1];

const sandbox = mkdtempSync(join(tmpdir(), "exsiem-transport-"));
const shims = join(sandbox, "bin"); mkdirSync(shims);
// chown needs root; curl must fail fast (no nginx here); both are shimmed.
writeFileSync(join(shims, "chown"), "#!/usr/bin/env bash\nexit 0\n"); chmodSync(join(shims, "chown"), 0o755);
writeFileSync(join(shims, "curl"), "#!/usr/bin/env bash\nexit 7\n"); chmodSync(join(shims, "curl"), 0o755);

/**
 * Load install.sh's functions and run a snippet. `--help` on the argument
 * vector suppresses the installer's log-file preamble (it tees stdout
 * otherwise); detached:true puts the child in its own session with no
 * controlling terminal, so /dev/tty cannot be opened — the CI condition.
 */
function run(snippet: string, env: Record<string, string> = {}) {
  const r = spawnSync("bash", ["-c", `source "$1" >/dev/null 2>&1 || true; set +e; trap - ERR; ${snippet}`, "_", INSTALL_SH, "--help"], {
    detached: true, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 120_000,
    env: { ...process.env, PATH: `${shims}:${process.env.PATH}`, EXSIEM_INSTALL_DIR: join(sandbox, "install"), ...env },
  });
  return { status: r.status, out: ((r.stdout || "") + (r.stderr || "")).replace(/\x1b\[[0-9;]*m/g, "") };
}

try {
  console.log("\n── 1. select_transport_policy decides, or refuses, before anything else ──");
  for (const mode of ["standalone", "manager"]) {
    // `exit 1` inside the function ends the sourced shell, so the process
    // status is the verdict — and nothing after the call runs, which is the
    // point: the host is never reached.
    const r = run(`DEPLOY_MODE=${mode}; select_transport_policy; echo "UNREACHED"`);
    ok(r.status === 1 && !/UNREACHED/.test(r.out), `${mode}: no transport flag, no terminal → exits 1 (status ${r.status})`);
    ok(/--tls-self-signed/.test(r.out) && /--tls-cert/.test(r.out) && /--tls-key/.test(r.out) && /--allow-plaintext/.test(r.out), `${mode}: …naming all three options`);
    ok(/Nothing has been changed/.test(r.out), `${mode}: …and saying the host is untouched`);
  }
  for (const mode of ["ingest", "database"]) {
    const r = run(`DEPLOY_MODE=${mode}; select_transport_policy; echo "rc=$? mode=[$TRANSPORT_MODE]"`);
    ok(/rc=0 mode=\[\]/.test(r.out), `${mode}: no web front door — no transport decision, exit 0`);
  }
  {
    const r = run(`DEPLOY_MODE=standalone; ASSUME_YES=true; select_transport_policy; echo "UNREACHED"`);
    ok(r.status === 1 && !/UNREACHED/.test(r.out) && /--yes/.test(r.out), "--yes does not choose a transport: still exit 1, and it says so");
  }
  {
    const r = run(`parse_args --allow-plaintext; DEPLOY_MODE=standalone; select_transport_policy; echo "rc=$? mode=[$TRANSPORT_MODE]"`);
    ok(/rc=0 mode=\[plaintext\]/.test(r.out), "--allow-plaintext proceeds past validation as mode plaintext");
    ok(/PLAINTEXT/.test(r.out) && /lab only/i.test(r.out), "…and is announced as plaintext, lab only");
  }
  {
    const r = run(`parse_args --tls-self-signed; DEPLOY_MODE=manager; select_transport_policy; echo "rc=$? mode=[$TRANSPORT_MODE]"`);
    ok(/rc=0 mode=\[self-signed\]/.test(r.out), "--tls-self-signed → mode self-signed");
  }
  {
    const crt = join(sandbox, "t.crt"), key = join(sandbox, "t.key"); writeFileSync(crt, "x"); writeFileSync(key, "x");
    const r = run(`parse_args --tls-cert ${crt} --tls-key ${key}; DEPLOY_MODE=standalone; select_transport_policy; echo "rc=$? mode=[$TRANSPORT_MODE]"`);
    ok(/rc=0 mode=\[tls\]/.test(r.out), "--tls-cert + --tls-key → mode tls");
    const half = run(`parse_args --tls-cert ${crt}; DEPLOY_MODE=standalone; select_transport_policy; echo "UNREACHED"`);
    ok(half.status === 1 && !/UNREACHED/.test(half.out) && /together/.test(half.out), "--tls-cert alone is refused (it used to fall back to plain HTTP silently)");
    const both = run(`parse_args --tls-self-signed --allow-plaintext; DEPLOY_MODE=standalone; select_transport_policy; echo "UNREACHED"`);
    ok(both.status === 1 && !/UNREACHED/.test(both.out) && /contradict/.test(both.out), "--tls-self-signed with --allow-plaintext is refused");
  }
  ok(/--tls-self-signed/.test(src.slice(src.indexOf('echo "Usage: sudo bash install.sh'), src.indexOf("Env vars: EXSIEM_INSTALL_DIR"))) &&
     /--allow-plaintext/.test(src.slice(src.indexOf('echo "Usage: sudo bash install.sh'), src.indexOf("Env vars: EXSIEM_INSTALL_DIR"))),
     "--help documents both new flags");

  console.log("\n── 2. main(): decided after the mode is known, before the first host mutation ──");
  const main = body("main");
  const at = (s: string) => main.indexOf(s);
  ok(at("select_transport_policy") > 0, "main calls select_transport_policy");
  ok(at("select_transport_policy") > at("select_deployment_mode"), "…after select_deployment_mode (the mode decides whether it applies)");
  for (const step of ["offline_preflight", "update_system", "tune_os", "install_nginx", "create_env_config"]) {
    ok(at("select_transport_policy") < at(step), `…before ${step}`);
  }
  ok(at("setup_self_signed_tls") > at("setup_application") && at("setup_self_signed_tls") < at("create_env_config"), "setup_self_signed_tls runs before create_env_config (COOKIE_SECURE) and configure_nginx (which installs the pair)");

  console.log("\n── 3. install_nginx opens only what the transport serves ──");
  const ngx = body("install_nginx");
  ok(/_ngx_profile='Nginx Full'/.test(ngx) && /"\$TRANSPORT_MODE" == "plaintext"[\s\S]*?_ngx_profile='Nginx HTTP'/.test(ngx), "'Nginx Full' with TLS, 'Nginx HTTP' (80 only) for plaintext");
  ok(/ufw allow "\$_ngx_profile"/.test(ngx) && !/ufw allow 'Nginx Full'/.test(ngx), "the profile variable is what ufw opens — no unconditional 'Nginx Full'");
  ok(/UFW_RULES_MARKER/.test(ngx) && /^UFW_RULES_MARKER="\/etc\/exsiem\/installer-ufw-rules"/m.test(src), "what was opened is recorded in /etc/exsiem/installer-ufw-rules");
  ok(/installer-ufw-rules/.test(readFileSync(join(ROOT, "uninstall.sh"), "utf8")), "…and uninstall.sh reads that record");

  console.log("\n── 4. create_env_config pins the listener per mode (run for real) ──");
  const dir = join(sandbox, "install"); mkdirSync(dir, { recursive: true });
  const envOf = (snippet: string, extra: Record<string, string> = {}) => {
    rmSync(join(dir, ".env"), { force: true });
    const r = run(`${snippet}; create_env_config; echo "rc=$?"`, extra);
    return { r, env: existsSync(join(dir, ".env")) ? readFileSync(join(dir, ".env"), "utf8") : "" };
  };
  const line = (env: string, k: string) => (env.match(new RegExp(`^${k}=(.*)$`, "m")) || [undefined, undefined])[1];
  {
    const { r, env } = envOf("DEPLOY_MODE=standalone; TRANSPORT_MODE=plaintext; APP_PORT=5000");
    ok(/rc=0/.test(r.out) && env.length > 0, "standalone (plaintext): .env written");
    ok(line(env, "HOST") === "127.0.0.1", "standalone: HOST=127.0.0.1 — nginx is the port's only client");
    ok(line(env, "TRUSTED_PROXY_HOPS") === "1", "standalone: TRUSTED_PROXY_HOPS=1 (the nginx it configured)");
    ok(line(env, "COOKIE_SECURE") === "false", "standalone plaintext: COOKIE_SECURE=false");
    ok(/# PUBLIC_BASE_URL=http:\/\//.test(env), "plaintext: the PUBLIC_BASE_URL hint is http://");
  }
  {
    const crt = join(sandbox, "s.crt"), key = join(sandbox, "s.key"); writeFileSync(crt, "x"); writeFileSync(key, "x");
    const { env } = envOf(`DEPLOY_MODE=standalone; TRANSPORT_MODE=self-signed; TLS_CERT_PATH=${crt}; TLS_KEY_PATH=${key}`);
    ok(line(env, "COOKIE_SECURE") === "true", "standalone TLS: COOKIE_SECURE=true from the first boot");
    ok(/# PUBLIC_BASE_URL=https:\/\//.test(env), "TLS: the PUBLIC_BASE_URL hint is https://");
    ok(line(env, "HOST") === "127.0.0.1", "standalone TLS: still loopback");
  }
  {
    const { env } = envOf("DEPLOY_MODE=manager; TRANSPORT_MODE=self-signed; MANAGER_IP=10.0.0.1; APP_PORT=5000");
    ok(line(env, "HOST") === "0.0.0.0", "manager: HOST=0.0.0.0 — ingest nodes dial the port directly");
    ok(!/^HOST=127\.0\.0\.1/m.test(env), "manager: no loopback HOST");
    ok(line(env, "TRUSTED_PROXY_HOPS") === "1", "manager: TRUSTED_PROXY_HOPS=1 for the browser path through nginx");
    ok(/ufw allow from <ingest-node-ip> to any port 5000/.test(env), "manager: the .env says how to restrict the port to ingest nodes");
  }
  {
    const { env } = envOf("DEPLOY_MODE=ingest; MANAGER_IP=10.0.0.1; MANAGER_PORT=5000; CLUSTER_KEY=k; NODE_NAME=n; APP_PORT=5000");
    ok(line(env, "HOST") === "0.0.0.0", "ingest: HOST=0.0.0.0 — collectors dial it directly");
    ok(line(env, "TRUSTED_PROXY_HOPS") === "0", "ingest: TRUSTED_PROXY_HOPS=0 — there is no proxy to trust");
  }
  {
    // A re-run keeps what the operator set, like the secrets.
    writeFileSync(join(dir, ".env"), "SESSION_SECRET=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\nHOST=0.0.0.0\nTRUSTED_PROXY_HOPS=2\n");
    const r = run("DEPLOY_MODE=standalone; TRANSPORT_MODE=plaintext; create_env_config; echo rc=$?");
    const env = readFileSync(join(dir, ".env"), "utf8");
    ok(line(env, "HOST") === "0.0.0.0" && line(env, "TRUSTED_PROXY_HOPS") === "2", "re-run: operator-set HOST and TRUSTED_PROXY_HOPS are preserved");
    ok(/HOST=0\.0\.0\.0 carried over/.test(r.out) && /reachable from the network beside nginx/.test(r.out), "…and a standalone host kept off loopback is warned about");
  }

  console.log("\n── 5. display_summary: no http:// address without saying what it is ──");
  const summary = (mode: string, transport: string, extra = "") =>
    run(`DEPLOY_MODE=${mode}; TRANSPORT_MODE=${transport}; APP_PORT=5000; INSTALL_LOG=${join(sandbox, "log")}; ${extra ? extra + "; " : ""}display_summary`);
  {
    const p = summary("standalone", "plaintext");
    const web = p.out.split("\n").find((l) => /Web UI\s+→/.test(l)) || "";
    ok(/http:\/\//.test(web) && /PLAINTEXT — lab only/.test(web), `plaintext: the Web UI line carries the label: ${web.trim()}`);
    ok(/PLAINTEXT — lab only, not production/.test(p.out), "plaintext: the final box says lab only, not production");
    const reminders = p.out.slice(p.out.indexOf("Security reminders:")).split("\n")[1] || "";
    ok(/SERVES LOGINS AND EVIDENCE OVER HTTP/.test(reminders), "plaintext: the security reminders lead with what this install does");
    ok(/--tls-self-signed/.test(p.out), "plaintext: says how to move to HTTPS");
    ok(!/Web UI \(network\)/.test(p.out), "no 'Web UI (network) → http://<ip>:5000' line — the port is loopback-only now");
    ok(/http:\/\/127\.0\.0\.1:5000 \(loopback only/.test(p.out), "the app port is described as loopback-only");
  }
  {
    const t = summary("standalone", "self-signed");
    const network = t.out.split("\n").filter((l) => /http:\/\//.test(l) && !/127\.0\.0\.1|localhost/.test(l));
    ok(network.length === 0, `TLS: no network http:// address anywhere in the summary${network.length ? ` — ${network[0].trim()}` : ""}`);
    ok(/Web UI\s+→\s+https:\/\//.test(t.out), "TLS: the Web UI line is https://");
    ok(/SERVER_FINGERPRINT/.test(t.out) && /System → Certificates/.test(t.out) && /does not pin it for you/.test(t.out), "self-signed: says how to replace the cert and what agents need, truthfully");
    ok(/ufw allow 'Nginx Full'/.test(t.out) && !/ufw allow 22,80,443/.test(t.out), "TLS: the firewall reminder opens Nginx Full");
  }
  {
    const m = summary("manager", "self-signed", "MANAGER_IP=10.0.0.1; CLUSTER_KEY=k");
    ok(/Manager URL\s+→ http:\/\/10\.0\.0\.1:5000\s+PLAINTEXT cluster transport/.test(m.out), "manager without cluster TLS: the http:// manager URL is labelled PLAINTEXT");
    ok(/ufw allow from <ingest-ip> to any port 5000/.test(m.out), "manager: told to restrict the app port to ingest nodes");
  }
  // Source-level backstop for the same rule: every literal http:// the
  // summary prints for a network address sits on a line that says PLAINTEXT.
  const naked = body("display_summary").split("\n").filter((l) => /echo/.test(l) && /http:\/\//.test(l) && !/127\.0\.0\.1|localhost/.test(l) && !/PLAINTEXT/.test(l));
  ok(naked.length === 0, `display_summary has no unlabelled network http:// line${naked.length ? ` — ${naked[0].trim()}` : ""}`);
} finally {
  rmSync(sandbox, { recursive: true, force: true });
}

console.log(`\n═══════════════════════════════════════════════════\n  Installer transport policy: ${passed} passed, ${failed} failed\n═══════════════════════════════════════════════════`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
