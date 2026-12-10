/** ExSIEM — release regression test. */
/**
 * `exsiem-reset-password` gets an operator back into a locked-out local account.
 *
 * The first customer to ask could reach the sign-in page but had no active
 * session, no passkey and no other admin, and ExSIEM had no supported way back
 * in. This holds the command that now is one:
 *
 *   - built: `npm run build` bundles server/resetPasswordCli.ts into
 *     dist/exsiem-reset-password.js (the same esbuild flags are used here);
 *   - installed: install.sh writes the root-only command, create_update_script
 *     writes it (so exsiem-update adds it to a server installed before it), the
 *     RHEL /usr/bin link and uninstall cover it, and both Docker images carry it;
 *   - live, against a real server and database: a locked-out superadmin with a
 *     session open gets a new password through the app's own rules and cost;
 *     the lockout clears; the old password and the old session stop working;
 *     another user's session does not; an audit event records it; a weak
 *     password, an SSO-only account and an unknown email change nothing; and
 *     the interactive prompt (a real pseudo-terminal) asks twice and refuses a
 *     mismatch;
 *   - documented in README, GETTING_STARTED.md and DEPLOYMENT.md.
 *
 * Run: DATABASE_URL=… SESSION_SECRET=… npx tsx tests/exsiem-reset-password.test.ts
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { LiveServer } from "./_live-api-key-server";

const root = join(import.meta.dirname, "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

console.log("\n── built, installed, documented ──");
const pkg = JSON.parse(read("package.json"));
ok(/esbuild server\/resetPasswordCli\.ts --platform=node --packages=external --bundle --format=esm --outfile=dist\/exsiem-reset-password\.js/.test(pkg.scripts.build),
  "npm run build bundles server/resetPasswordCli.ts into dist/exsiem-reset-password.js");
const appRounds = Number(/const SALT_ROUNDS = (\d+);/.exec(read("server/localAuth.ts"))?.[1]);
const cliRounds = Number(/export const RESET_SALT_ROUNDS = (\d+);/.exec(read("server/resetPasswordCli.ts"))?.[1]);
ok(appRounds > 0 && appRounds === cliRounds, `it hashes at the app's bcrypt cost  [app ${appRounds}, command ${cliRounds}]`);

const sandbox = mkdtempSync(join(root, ".reset-password-test-"));
try {
  const gen = (fn: string) => spawnSync("bash", ["-c", `source ./install.sh >/dev/null 2>&1; ${fn}`], {
    cwd: root, env: { ...process.env, EXSIEM_HELPER_BIN_DIR: join(sandbox, "bin"), EXSIEM_INSTALL_DIR: "/srv/exsiem-x", EXSIEM_UPDATE_STATE_DIR: join(sandbox, "state") }, encoding: "utf8" });
  const g = gen("create_reset_password_command");
  const cmdFile = join(sandbox, "bin", "exsiem-reset-password");
  const cmd = existsSync(cmdFile) ? readFileSync(cmdFile, "utf8") : "";
  ok(g.status === 0 && cmd.length > 0, `install.sh writes the exsiem-reset-password command  [exit ${g.status}]`);
  ok(/\[\[ \$EUID -ne 0 \]\]/.test(cmd) && /Run as root: sudo exsiem-reset-password/.test(cmd), "…which refuses to run except as root (DATABASE_URL lives in the root-readable .env)");
  ok(cmd.includes('INSTALL_DIR="/srv/exsiem-x"') && /exec "\$NODE" "\$CLI" "\$@"/.test(cmd) && cmd.includes('CLI="$INSTALL_DIR/dist/exsiem-reset-password.js"'),
    "…and runs the built command from the install directory it was generated for");
  ok(/sudo exsiem-update/.test(cmd) && /\/opt\/node22\/bin\/node/.test(cmd), "…says to update when the build predates it, and finds the node the service uses");
  ok(spawnSync("bash", ["-n", cmdFile]).status === 0, "…and is valid bash");
  // The function body holds heredocs with lines of their own that are just "}",
  // so it is cut at the next top-level function instead.
  const ins = read("install.sh");
  const updStart = ins.indexOf("\ncreate_update_script() {");
  const updFn = updStart < 0 ? "" : ins.slice(updStart, ins.indexOf("\ncreate_reset_password_command() {", updStart));
  ok(/\n\s+create_reset_password_command\n/.test(updFn), "create_update_script writes it, so exsiem-update adds it to a server installed before it existed");
  ok(/\n\s+_rhel_link_helpers_for_sudo\n/.test(updFn), "…and links it for RHEL's sudo there too, since an update does not run the installer's main");
  ok(/for h in [^;]*\bexsiem-reset-password\b/.test(read("install.sh")), "RHEL: it is in the list of helpers linked into /usr/bin");
  const un = read("uninstall.sh");
  ok(/for _hl in [^;]*\bexsiem-reset-password\b/.test(un) && /for helper in [^;]*\/usr\/local\/bin\/exsiem-reset-password\b/.test(un)
    && /_still_file \/usr\/local\/bin\/exsiem-reset-password/.test(un), "uninstall.sh removes it, its RHEL link, and checks it is gone");
  for (const df of ["Dockerfile", "deploy/Dockerfile"]) {
    const s = read(df);
    const at = s.indexOf("/usr/local/bin/exsiem-reset-password"), user = s.lastIndexOf("\nUSER ");
    ok(at > 0 && at < user && s.includes('exec node /app/dist/exsiem-reset-password.js "$@"'), `${df} installs the command (as root, before USER)`);
  }
  for (const doc of ["README.md", "GETTING_STARTED.md", "DEPLOYMENT.md"]) {
    ok(read(doc).includes("exsiem-reset-password"), `${doc} tells a locked-out operator about it`);
  }

  // ── The real bundle, against a real server ────────────────────────────────
  if (!process.env.DATABASE_URL) {
    console.log("\n  (DATABASE_URL not set — the live half did not run)");
    failed++;
  } else {
    const bundle = join(sandbox, "exsiem-reset-password.js");
    execFileSync("npx", ["esbuild", "server/resetPasswordCli.ts", "--platform=node", "--packages=external", "--bundle", "--format=esm", `--outfile=${bundle}`, "--log-level=warning"], { cwd: root });

    // A stand-in install directory: DATABASE_URL in its .env and NOT in the
    // environment, the way the root-only command runs it.
    const app = join(sandbox, "app");
    execFileSync("mkdir", ["-p", app]);
    writeFileSync(join(app, ".env"), `NODE_ENV=production\nDATABASE_URL="${process.env.DATABASE_URL}"\n`);
    symlinkSync(join(root, "node_modules"), join(app, "node_modules"));
    const env = { ...process.env, EXSIEM_INSTALL_DIR: app } as NodeJS.ProcessEnv;
    delete env.DATABASE_URL;
    const run = (args: string[], input?: string) => spawnSync(process.execPath, [bundle, ...args], { cwd: app, env, input, encoding: "utf8" });

    const srv = new LiveServer();
    if (!(await srv.start())) { ok(false, "the live server starts"); }
    else try {
      const db = (srv as any).client;
      const base = (srv as any).base as string;
      const login = (email: string, password: string) => fetch(`${base}/api/auth/login`, { method: "POST",
        headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: JSON.stringify({ email, password }) });

      console.log("\n── a locked-out superadmin, live ──");
      const t = await srv.tenant("reset");
      const admin = await srv.user("admin", "superadmin", t);
      const other = await srv.user("other", "analyst", t);
      const oldCookie = await srv.login(admin.email);
      const otherCookie = await srv.login(other.email);
      await db.query(`UPDATE users SET login_attempts = 10, locked_until = now() + interval '1 hour' WHERE id = $1`, [admin.id]);
      ok((await login(admin.email, srv.password)).status === 401, "locked: even the right password is refused");

      const listed = run(["--list"]);
      ok(listed.status === 0 && new RegExp(`${admin.email}\\s+superadmin\\s+active, LOCKED`).test(listed.stdout), "--list shows the account, its role and that it is locked");

      const weak = run([admin.email.toUpperCase(), "--password-stdin"], "password123\n");
      const afterWeak = (await db.query(`SELECT locked_until FROM users WHERE id = $1`, [admin.id])).rows[0];
      ok(weak.status === 1 && /commonly breached/.test(weak.stderr) && afterWeak.locked_until !== null,
        `a breached password is refused by the app's own rule and nothing changes  [${weak.stderr.trim().slice(0, 70)}]`);

      const NEW = "Fresh-Admin-Passw0rd!";
      const r = run([admin.email.toUpperCase(), "--password-stdin"], `${NEW}\n`);
      ok(r.status === 0 && /Password reset for .*\(superadmin\)\. Lockout cleared; 1 session\(s\) signed out\./.test(r.stdout),
        `the reset runs, read from the install's .env, matching the email in any case  [${r.stdout.split("\n")[0]}]`);
      const row = (await db.query(`SELECT login_attempts, locked_until, password_hash, role, mfa_enabled, is_active FROM users WHERE id = $1`, [admin.id])).rows[0];
      ok(row.login_attempts === 0 && row.locked_until === null, "the failed-attempt counter and the lockout are cleared");
      ok(String(row.password_hash).startsWith(`$2b$${appRounds}$`), `stored as bcrypt at the app's cost  [${String(row.password_hash).slice(0, 7)}]`);
      ok(row.role === "superadmin" && row.is_active === true && row.mfa_enabled !== true, "role, active flag and MFA are untouched");
      ok((await login(admin.email, NEW)).status === 200, "the new password signs in");
      ok((await login(admin.email, srv.password)).status === 401, "the old one does not");
      ok((await srv.request("GET", "/api/auth/user", { cookie: oldCookie })).status === 401, "the admin's old session is signed out");
      ok((await srv.request("GET", "/api/auth/user", { cookie: otherCookie })).status === 200, "another user's session is not");
      const audit = (await db.query(`SELECT severity, user_id, details FROM security_audit_events WHERE event_type = 'password_reset' AND user_id = $1`, [admin.id])).rows;
      ok(audit.length === 1 && audit[0].severity === "high" && audit[0].details?.via === "exsiem-reset-password", "a high-severity password_reset audit event records it");

      console.log("\n── what it refuses ──");
      const unknown = run(["nobody-at-all@example.test", "--password-stdin"], `${NEW}\n`);
      ok(unknown.status === 1 && /No account with the email/.test(unknown.stderr), "an unknown email exits 1 and changes nothing");
      const sso = await srv.user("sso", "admin", t);
      await db.query(`UPDATE users SET password_hash = NULL WHERE id = $1`, [sso.id]);
      const ssoRun = run([sso.email, "--password-stdin"], `${NEW}\n`);
      const ssoRow = (await db.query(`SELECT password_hash FROM users WHERE id = $1`, [sso.id])).rows[0];
      ok(ssoRun.status === 1 && /single sign-on/.test(ssoRun.stderr) && ssoRow.password_hash === null,
        "an SSO-only account is refused: the command never gives it a local password");
      ok(run([]).status === 2 && run(["a@b.test", "c@d.test"]).status === 2, "no email, or two, is a usage error");
      const noDb = spawnSync(process.execPath, [bundle, admin.email], { cwd: sandbox, env: { ...env, EXSIEM_INSTALL_DIR: join(sandbox, "nowhere") }, encoding: "utf8" });
      ok(noDb.status === 1 && /^DATABASE_URL is not set/.test(noDb.stderr) && !/\n\s+at /.test(noDb.stderr),
        `with no DATABASE_URL anywhere it says where it looked, as a message, not a stack trace  [${noDb.stderr.split("\n").length} line(s)]`);

      console.log("\n── the prompt, on a real terminal ──");
      const PROMPTED = "Prompted-Passw0rd-42!";
      // A person at a terminal: each line is typed only once its prompt shows
      // ("paste" sends them all in one write, before the second prompt).
      const pty = (lines: string[], paste = false) => spawnSync("python3", ["-I", "-c", `
import os, pty, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execve(sys.argv[1], sys.argv[1:4], {**os.environ})
out = b""
seen = 0
lines = sys.argv[5:]
paste = sys.argv[4] == "paste"
for n, line in enumerate(lines):
    if paste and n > 0:
        continue
    deadline = time.time() + 20
    while b": " not in out[seen:] and time.time() < deadline:
        try: out += os.read(fd, 4096)
        except OSError: break
    os.write(fd, b"".join(l.encode() + b"\\r" for l in lines) if paste else line.encode() + b"\\r")
    out = out + b"<sent>"
    seen = len(out)
while True:
    try:
        b = os.read(fd, 4096)
        if not b: break
        out += b
    except OSError: break
_, st = os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors="replace")); sys.exit(os.waitstatus_to_exitcode(st))
`, process.execPath, bundle, admin.email, paste ? "paste" : "type", ...lines], { cwd: app, env, encoding: "utf8", timeout: 60_000 });
      const mismatch = pty([PROMPTED, PROMPTED + "x"]);
      ok(mismatch.status === 1 && /New password: <sent>[\s\S]*Again: <sent>[\s\S]*differ/.test(mismatch.stdout) && !mismatch.stdout.includes(PROMPTED),
        `it asks twice without echoing, and a mismatch changes nothing  [exit ${mismatch.status}]`);
      const good = pty([PROMPTED, PROMPTED]);
      ok(good.status === 0 && /Password reset for/.test(good.stdout) && !good.stdout.includes(PROMPTED), `two matching entries reset it, never echoed  [exit ${good.status}]`);
      ok((await login(admin.email, PROMPTED)).status === 200, "…and that password signs in");
      const PASTED = "Pasted-Passw0rd-77!";
      const pasted = pty([PASTED, PASTED], true);
      ok(pasted.status === 0 && /Again: [\s\S]*Password reset for/.test(pasted.stdout) && !pasted.stdout.includes(PASTED),
        `both lines pasted at once answer both prompts (the second is not dropped)  [exit ${pasted.status ?? "timed out"}]`);
      ok((await login(admin.email, PASTED)).status === 200, "…and the pasted password signs in");
    } finally {
      await srv.teardown();
    }
  }
} finally {
  rmSync(sandbox, { recursive: true, force: true });
}

console.log(`\nexsiem-reset-password: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
