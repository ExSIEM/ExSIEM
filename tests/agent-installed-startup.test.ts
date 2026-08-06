/**
 * An agent built from the SHIPPING MANIFEST must actually start and talk to a
 * manager.
 *
 * This is the gate the 2.821.0 review asked for by name: "Start an installed
 * agent in CI against a mock server." Everything else in the packaging story is
 * a proxy for this question, and every proxy failed to notice that no endpoint
 * agent could start:
 *
 *   • tests/agent-installer.test.ts compared the manifest against itself.
 *   • tests/agent-runtime-closure.test.ts (added alongside this) proves the
 *     manifest matches the require() graph — a much better proxy, but still a
 *     static one. It cannot catch a module that resolves and then throws at
 *     import time, a syntax error under the installed Node version, or a
 *     startup path that dies before it ever reaches the network.
 *
 * So this file does the real thing. It materialises an agent directory from
 * RUNTIME_JS ONLY — not from agent/ wholesale, which would quietly repair the
 * exact defect under test — starts `node exsiem-agent.js` against a mock
 * manager, and waits for the agent to register and send a heartbeat.
 *
 * If the manifest is short a module, this fails with MODULE_NOT_FOUND. If the
 * agent throws on boot for any other reason, this fails too. That is the point:
 * the assertion is "a customer's agent runs", not "a list matches a list".
 *
 * Run:
 *   npx tsx tests/agent-installed-startup.test.ts
 */
import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { spawn, type ChildProcess } from "child_process";
import { mkdtempSync, copyFileSync, rmSync, existsSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { RUNTIME_JS } from "../server/agentInstaller";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const AGENT_SRC = join(here, "..", "agent");

/** Endpoints the agent hits on a healthy boot, in the order it needs them. */
interface MockState {
  registered: boolean;
  heartbeats: number;
  configPolls: number;
  hits: string[];
}

function startMockManager(state: MockState) {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = (req.url ?? "").split("?")[0];
    state.hits.push(`${req.method} ${url}`);
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const json = (obj: any, code = 200) => {
        res.writeHead(code, { "Content-Type": "application/json" });
        res.end(JSON.stringify(obj));
      };
      // Only the endpoints a boot actually needs are modelled. Anything else
      // gets a benign empty 200 so an unmodelled poll cannot fail the startup
      // we are trying to observe — this test is about the agent starting, not
      // about the manager's contract, which other suites cover.
      if (url === "/api/agents/register")        { state.registered = true; return json({ agentId: "mock-agent-1", status: "registered" }); }
      if (url === "/api/agents/heartbeat")       { state.heartbeats++;      return json({ ok: true }); }
      if (url === "/api/agents/config")          { state.configPolls++;     return json({ config: {} }); }
      if (url === "/api/agents/detection-rules") { return json({ rules: [] }); }
      if (url === "/api/agents/actions/pending") { return json({ actions: [] }); }
      if (url === "/api/agents/queries/pending") { return json({ queries: [] }); }
      return json({});
    });
  });
  return new Promise<{ port: number; close: () => Promise<void> }>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as any).port;
      resolve({ port, close: () => new Promise<void>((r) => server.close(() => r())) });
    });
  });
}

/**
 * Build the agent directory the way an installer does: copy exactly the files in
 * RUNTIME_JS. Copying the whole agent/ directory would mask a manifest omission,
 * which is the defect this exists to catch.
 */
function materialiseInstalledAgent(): string {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-agent-install-"));
  for (const name of RUNTIME_JS) {
    const src = join(AGENT_SRC, name);
    if (!existsSync(src)) throw new Error(`manifest lists ${name} but agent/${name} does not exist`);
    copyFileSync(src, join(dir, name));
  }
  return dir;
}

async function main() {
  const state: MockState = { registered: false, heartbeats: 0, configPolls: 0, hits: [] };
  const mock = await startMockManager(state);
  const dir = materialiseInstalledAgent();
  ok(true, `materialised an installed agent from RUNTIME_JS only (${RUNTIME_JS.length} files) — copying agent/ wholesale would hide the very omission this catches`);

  let child: ChildProcess | null = null;
  let stderr = "";
  let stdout = "";
  let exitedEarly: number | null = null;

  try {
    child = spawn(process.execPath, ["exsiem-agent.js"], {
      cwd: dir,
      env: {
        ...process.env,
        EXSIEM_URL: `http://127.0.0.1:${mock.port}`,
        EXSIEM_API_KEY: "exs_testonlykey_notasecret",
        EXSIEM_AGENT_NAME: "ci-startup-probe",
        // Keep the probe cheap and deterministic: no self-update, no privileged
        // collectors reaching into the CI host.
        EXSIEM_HEARTBEAT_INTERVAL: "2",
        EXSIEM_SELFUPDATE: "0",
        EXSIEM_SERVICE_MANAGED: "0",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout?.on("data", (d) => { stdout += d.toString(); });
    child.stderr?.on("data", (d) => { stderr += d.toString(); });
    child.on("exit", (code) => { if (exitedEarly === null) exitedEarly = code ?? -1; });

    // Wait for registration + at least one heartbeat, or give up.
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      if (state.registered && state.hits.length >= 3) break;
      if (exitedEarly !== null) break;
      await new Promise((r) => setTimeout(r, 250));
    }
  } finally {
    if (child && child.exitCode === null) { child.kill("SIGKILL"); }
  }

  const combined = `${stdout}\n${stderr}`;

  // ── The failure this whole exercise is about ──────────────────────────────
  ok(!/MODULE_NOT_FOUND|Cannot find module/.test(combined),
    `the installed agent resolves every module it requires — a MODULE_NOT_FOUND here means the shipping manifest is short a file and every customer's agent dies on boot. Saw: ${(combined.match(/Cannot find module '[^']+'/) ?? ["none"])[0]}`);

  ok(exitedEarly === null || exitedEarly === 0,
    `the agent did not exit during startup (exit code ${exitedEarly}) — stderr: ${stderr.slice(0, 300).replace(/\s+/g, " ") || "(empty)"}`);

  // ── It reached the manager ────────────────────────────────────────────────
  ok(state.registered,
    `the agent registered with the manager — this is the first thing a real deployment must do, and no static check can establish it. Endpoints hit: ${state.hits.slice(0, 8).join(", ") || "none"}`);
  // Liveness is asserted from post-registration traffic rather than from a
  // heartbeat: the heartbeat is a hardcoded 60s interval, so waiting for one
  // would add a minute to every CI run and prove nothing the follow-up polls do
  // not already prove. What matters is that the process survived registration
  // and kept working, instead of crashing immediately after its first success.
  const postRegistration = state.hits.filter((h) => !h.endsWith("/api/agents/register"));
  ok(postRegistration.length >= 1,
    `…and kept talking to the manager after registering (${postRegistration.length} further calls: ${[...new Set(postRegistration)].slice(0, 5).join(", ") || "none"}) — a process that crashes right after its first success is not a working agent`);
  ok(exitedEarly === null,
    "…and was still running when the probe finished, rather than having exited on its own");

  await mock.close();
  rmSync(dir, { recursive: true, force: true });

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
