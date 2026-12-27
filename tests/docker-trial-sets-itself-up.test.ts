/** ExSIEM — release regression test. */
// @needs-seconds 300 — longer than a short per-file limit; the runner honours this (tools/lib/test-time-limit.cjs).
/**
 * `bash scripts/quickstart.sh try` ends at a populated console: an admin
 * account exists, demo data is loaded, and the person is told how to sign in.
 *
 * The Docker quick start used to stop at "open /register", which sends a first
 * visitor to the container logs for a one-time token and leaves them in an
 * empty console. scripts/trial-setup.sh does those steps for them. This runs
 * the real script against a stand-in ExSIEM (a local HTTP server answering the
 * same routes) and checks:
 *
 *   1. a fresh install: the token is read from the server's output (with a
 *      compose "service | " prefix), sent to /api/auth/register, the account
 *      signs in, demo data is requested, and the credentials land in a file
 *      only the owner can read;
 *   2. an install that already has an account: nothing is registered or
 *      seeded — the script never adds a second admin or demo data to a real
 *      install;
 *   3. no token in the output: it stops before registering and says how to
 *      register by hand;
 *   4. quickstart.sh's `try` runs it after the stack is up, and the
 *      credentials file is git-ignored.
 *
 * The full Docker path (build, start, this script) runs in
 * .github/workflows/docker-trial.yml.
 *
 * Run: npx tsx tests/docker-trial-sets-itself-up.test.ts
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { AddressInfo } from "node:net";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const TOKEN = "3w6Mrm3bbIph372VZW9Ay_c6Pd0fSrOI";
type Seen = { path: string; body: string }[];

async function standIn(firstInstall: boolean): Promise<{ url: string; seen: Seen; close: () => void }> {
  const seen: Seen = [];
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      seen.push({ path: `${req.method} ${req.url}`, body });
      const json = (code: number, o: unknown) => { res.writeHead(code, { "Content-Type": "application/json", "Set-Cookie": "sid=s1; Path=/" }); res.end(JSON.stringify(o)); };
      if (req.url === "/api/health") return json(200, { status: "ok" });
      if (req.url === "/api/auth/setup-status") return json(200, { firstInstall });
      if (req.url === "/api/auth/register") {
        const b = JSON.parse(body || "{}");
        return b.bootstrapToken === TOKEN ? json(201, { success: true }) : json(403, { message: "bad token" });
      }
      if (req.url === "/api/auth/login") return json(200, { success: true });
      if (req.url === "/api/demo/seed") return req.headers.cookie?.includes("sid=s1") ? json(200, { success: true }) : json(401, { message: "not signed in" });
      json(404, {});
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, seen, close: () => srv.close() };
}

function runScript(env: Record<string, string>): Promise<{ code: number | null; out: string }> {
  return new Promise((resolve) => {
    const child = spawn("bash", [join(ROOT, "scripts/trial-setup.sh")], { env: { ...process.env, ...env } });
    let out = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { out += d; });
    const t = setTimeout(() => child.kill("SIGKILL"), 120_000);
    child.on("close", (code) => { clearTimeout(t); resolve({ code, out }); });
  });
}

const work = mkdtempSync(join(tmpdir(), "exsiem-trial-"));
const banner = (prefix: string) => [
  "server starting", "=".repeat(72), "FIRST-ADMIN BOOTSTRAP TOKEN (required to register the first account):", "",
  `    ${TOKEN}`, "", "Enter this token on the registration page at /register, along with", "=".repeat(72),
].map((l) => prefix + l).join("\n") + "\n";

try {
  console.log("\n── 1. a fresh install ──");
  {
    const s = await standIn(true);
    const logs = join(work, "logs1"); writeFileSync(logs, banner("exsiem-1  | "));
    const creds = join(work, "creds1");
    const r = await runScript({ EXSIEM_TRY_URL: s.url, EXSIEM_TRY_LOGS_CMD: `cat '${logs}'`, EXSIEM_TRY_CREDS: creds });
    s.close();
    const reg = s.seen.find((x) => x.path === "POST /api/auth/register");
    ok(r.code === 0, `the script succeeds (exit ${r.code})`);
    ok(!!reg && JSON.parse(reg.body).bootstrapToken === TOKEN, "the token from the server's output (behind a compose prefix) is what registration receives");
    ok(s.seen.some((x) => x.path === "POST /api/auth/login") && s.seen.some((x) => x.path === "POST /api/demo/seed"),
      "it signs in and loads the demo data, in the signed-in session");
    const pw = existsSync(creds) ? /password=(.+)/.exec(readFileSync(creds, "utf8"))?.[1] ?? "" : "";
    ok(pw.length >= 20 && reg && JSON.parse(reg.body).password === pw && r.out.includes(pw), "a random password: registered, printed, and kept in the credentials file");
    ok(existsSync(creds) && (statSync(creds).mode & 0o077) === 0, "the credentials file is readable by its owner only");
    ok(/ExSIEM is ready\./.test(r.out) && r.out.includes(s.url) && /quickstart\.sh destroy/.test(r.out), "it prints the address, the account, and how to remove the trial");
  }

  console.log("\n── 2. an install that already has an account ──");
  {
    const s = await standIn(false);
    const logs = join(work, "logs2"); writeFileSync(logs, banner(""));
    const r = await runScript({ EXSIEM_TRY_URL: s.url, EXSIEM_TRY_LOGS_CMD: `cat '${logs}'`, EXSIEM_TRY_CREDS: join(work, "creds2") });
    s.close();
    ok(r.code === 0 && /already has an account/.test(r.out), "it says so and exits cleanly");
    ok(!s.seen.some((x) => /register|login|demo/.test(x.path)), "…and registers nothing, signs into nothing, seeds nothing");
  }

  console.log("\n── 3. no token in the server's output ──");
  {
    const s = await standIn(true);
    const logs = join(work, "logs3"); writeFileSync(logs, "server starting\nno banner here\n");
    const r = await runScript({ EXSIEM_TRY_URL: s.url, EXSIEM_TRY_LOGS_CMD: `cat '${logs}'`, EXSIEM_TRY_CREDS: join(work, "creds3") });
    s.close();
    ok(r.code !== 0 && /Register by hand at .*\/register/.test(r.out), "it fails, naming the manual path");
    ok(!s.seen.some((x) => /register/.test(x.path)), "…before any registration attempt");
  }

  console.log("\n── 4. wiring ──");
  {
    const qs = readFileSync(join(ROOT, "scripts/quickstart.sh"), "utf8");
    const iUp = qs.indexOf("docker compose up -d --build"), iTry = qs.indexOf("exec bash scripts/trial-setup.sh");
    ok(/try\)\s+TRY=1 ;;/.test(qs) && iUp > 0 && iTry > iUp, "quickstart.sh try starts the stack, then runs trial-setup.sh");
    ok(/^\.trial-credentials$/m.test(readFileSync(join(ROOT, ".gitignore"), "utf8")), ".trial-credentials is git-ignored");
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    ok(/bash scripts\/quickstart\.sh try/.test(readme), "README offers the one-command trial");
    const wf = existsSync(join(ROOT, ".github/workflows/docker-trial.yml")) ? readFileSync(join(ROOT, ".github/workflows/docker-trial.yml"), "utf8") : "";
    ok(/bash scripts\/quickstart\.sh try 2>&1 \| tee trial\.log/.test(wf) && /api\/demo\/status/.test(wf) && /offenses: 1, alerts: 1/.test(wf) && /already has an account/.test(wf),
      "docker-trial.yml runs the command, signs in with the printed password, requires offenses and alerts, and re-runs it");
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

console.log(`\n  Docker trial: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
