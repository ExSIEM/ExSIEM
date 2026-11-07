/** ExSIEM — release regression test. */
/**
 * The dev / from-source server must survive a request Vite refuses.
 *
 * server/vite.ts used to give Vite a customLogger whose error() called
 * process.exit(1). Vite reports a request for a file outside its serving
 * allow-list through logger.error (and answers 403), so a single
 * unauthenticated `GET /@fs/etc/passwd` stopped any instance running the dev
 * middleware. Errors are now fatal only while Vite is starting.
 *
 * This gate boots the real dev middleware (setupVite with the repo's
 * vite.config) in a child process, requests the refused path, and requires
 * that the request was answered 403 and that the server still answers the
 * next request. It also pins that an error during startup still exits.
 *
 * Run: npx tsx tests/vite-dev-refused-path-keeps-serving.test.ts
 */
import { spawn } from "node:child_process";
import http from "node:http";
import type { AddressInfo } from "node:net";

const CHILD_FLAG = "EXSIEM_VITE_REFUSED_PATH_CHILD";

async function child(): Promise<void> {
  const express = (await import("express")).default;
  const { setupVite } = await import("../server/vite");
  const app = express();
  const server = http.createServer(app);
  await setupVite(app, server);
  server.listen(0, "127.0.0.1", () => {
    const { port } = server.address() as AddressInfo;
    process.stdout.write(`PORT=${port}\n`);
  });
}

function get(port: number, path: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: "127.0.0.1", port, path, agent: false }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on("error", reject);
    req.setTimeout(30_000, () => req.destroy(new Error(`timeout on ${path}`)));
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let failures = 0;
function check(ok: boolean, label: string): void {
  if (ok) console.log(`  ok   ${label}`);
  else {
    failures++;
    console.log(`  FAIL ${label}`);
  }
}

async function parent(): Promise<void> {
  // ── 1. startup errors still exit; post-startup errors do not ──
  const { createDevServerLogger } = await import("../server/vite");
  const exits: number[] = [];
  const quiet = { ...((await import("vite")).createLogger("silent")) };
  const { logger, markStarted } = createDevServerLogger(quiet, (c) => exits.push(c));
  logger.error("startup failure");
  check(exits.length === 1 && exits[0] === 1, "an error before startup completes exits with 1");
  markStarted();
  logger.error("request-level failure");
  check(exits.length === 1, "an error after startup completes does not exit");

  // ── 2. the real dev middleware survives GET /@fs/etc/passwd ──
  const proc = spawn(process.execPath, [...process.execArgv, process.argv[1]], {
    env: { ...process.env, [CHILD_FLAG]: "1", NODE_ENV: "development" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let exitCode: number | null | undefined;
  proc.on("exit", (code) => (exitCode = code));
  let out = "";
  let err = "";
  proc.stdout.on("data", (d) => (out += d));
  proc.stderr.on("data", (d) => (err += d));

  try {
    const deadline = Date.now() + 120_000;
    let port = 0;
    while (!port && Date.now() < deadline && exitCode === undefined) {
      const m = out.match(/PORT=(\d+)/);
      if (m) port = Number(m[1]);
      else await sleep(100);
    }
    if (!port) {
      console.log(err.slice(-2000));
      check(false, "dev middleware booted");
      return;
    }
    check(true, `dev middleware booted on port ${port}`);

    let refused: { status: number; body: string } | null = null;
    try {
      refused = await get(port, "/@fs/etc/passwd");
    } catch (e) {
      console.log(`  (request error: ${(e as Error).message})`);
    }
    check(refused?.status === 403, `GET /@fs/etc/passwd answered 403 (got ${refused?.status ?? "no response"})`);
    check(!(refused?.body ?? "").includes("root:"), "the refused file's contents were not served");

    await sleep(1500);
    check(exitCode === undefined, `server still running after the refused request (exit code: ${exitCode ?? "none"})`);

    let next: { status: number; body: string } | null = null;
    try {
      next = await get(port, "/api/this-route-does-not-exist");
    } catch (e) {
      console.log(`  (request error: ${(e as Error).message})`);
    }
    check(next?.status === 404, `the next request is still answered (got ${next?.status ?? "no response"})`);
  } finally {
    if (exitCode === undefined) proc.kill("SIGKILL");
  }
}

if (process.env[CHILD_FLAG]) {
  child().catch((e) => {
    console.error(e);
    process.exit(2);
  });
} else {
  parent()
    .then(() => {
      console.log(failures ? `\nFAIL: ${failures} check(s) failed` : "\nPASS");
      process.exit(failures ? 1 : 0);
    })
    .catch((e) => {
      console.error(e);
      process.exit(1);
    });
}
