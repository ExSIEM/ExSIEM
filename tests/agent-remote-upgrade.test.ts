/**
 * "Update agent" from the console, end to end.
 *
 * A remote upgrade has one failure mode that matters and it is not an error
 * message — it is an upgrade that reports success and changes nothing. Three
 * separate ways to reach that state exist in this feature, and each is gated
 * here by OBSERVING THE OUTCOME rather than by reading the code:
 *
 *   1. A single-executable agent handed the ordinary manifest would download
 *      thirty-four .js files, verify every hash, swap them all in and restart —
 *      still running the code compiled inside its .exe. So the server signs a
 *      SEPARATE manifest for that install kind, and that manifest is checked
 *      here against the agent's own verifier.
 *   2. A manifest that advertises a newer version but lists NO files staged
 *      nothing, swapped nothing, and returned "applied". The SEA manifest is
 *      legitimately empty until the server has built the executable, so this is
 *      a state a real fleet reaches, not a hypothetical.
 *   3. Windows refuses to overwrite a running executable. The upgrade verified
 *      everything and then failed at the rename — or, worse, fell through to a
 *      copy that also failed.
 *
 * And the gate that matters most: a REAL agent process, booted against a mock
 * manager with active response OFF, is handed an upgrade_agent action and must
 * perform the upgrade and report it. That single assertion covers the capability
 * split (an update must not require arming containment first), the action
 * plumbing, and the upgrade itself.
 *
 * Run:
 *   npx tsx tests/agent-remote-upgrade.test.ts
 */
// The manifest signer derives its key from the server's own secret. Standalone
// runs have no .env; CI sets this at the workflow level. Set it before the
// server modules are imported, never overriding a real one.
process.env.SESSION_SECRET ||= "agent-remote-upgrade-gate-0123456789abcdef";

import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { spawn, type ChildProcess } from "child_process";
import { createRequire } from "module";
import { createHash } from "crypto";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { AGENT_ACTION_TYPES } from "../shared/schema";
import { validateAction } from "../server/activeResponse";
import { buildAgentSeaManifest, canonicalManifest, SEA_MANIFEST_FILENAME } from "../server/agentVersion";
import { AGENT_VERSION, RUNTIME_JS } from "../server/agentInstaller";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..");
const AGENT_SRC = join(ROOT, "agent");
const requireCjs = createRequire(import.meta.url);
const { createSelfUpdate, verifyManifestSignature, verifyManifestEd25519, isSupervised } = requireCjs("../agent/exsiem-selfupdate.js");
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

// The server signs manifests with this; the agent verifies with the same value
// when an operator has provisioned it as updateVerifyToken.
const SIGNING_KEY = "remote-upgrade-gate-key-not-a-secret";

// ───────────────────────────── 1. the command
console.log("\n1. upgrade_agent is a real command on the audited channel");
{
  ok((AGENT_ACTION_TYPES as readonly string[]).includes("upgrade_agent"),
    "upgrade_agent is an agent action type");
  const v = validateAction("upgrade_agent", {});
  ok(v.ok, `it validates with no parameters — got: ${v.error ?? "ok"}`);
  const withParams = validateAction("upgrade_agent", { version: "9.9.9" });
  ok(!withParams.ok,
    "and takes NO parameters: an operator console must not be able to aim an agent's " +
    "root-privileged self-replacement at a version or URL the server did not sign");

  // The active-response breaker caps DESTRUCTIVE actions per tenant. An update
  // is not one, and a fleet-wide update is the point — read the real list out of
  // the route rather than restating it here.
  const routes = readRouteSource();
  const m = /const DESTRUCTIVE_ACTIONS = \[([^\]]*)\]/.exec(routes);
  ok(m, "the breaker's action list is readable from server/routes.ts");
  const destructive = (m?.[1] ?? "").split(",").map((x) => x.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
  ok(!destructive.includes("upgrade_agent"),
    `updating is not rate-capped as a containment action (${destructive.join(", ")})`);
  for (const d of ["isolate_host", "kill_process", "disable_user", "block_ip"]) {
    ok(destructive.includes(d), `${d} is still capped by the breaker`);
  }
}

// ───────────────────────────── 2. the manifest an executable agent is given
console.log("\n2. a single-executable agent is offered the file that actually runs on it");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-seaman-"));
  try {
    const exe = join(dir, "generic.exe");
    const bytes = Buffer.from("MZ-not-really-a-pe-but-hashable");
    writeFileSync(exe, bytes);

    const man = buildAgentSeaManifest(exe);
    ok(man.version === AGENT_VERSION, "the SEA manifest advertises this server's agent version");
    ok(man.files.length === 1, `it offers exactly one file (${man.files.length})`);
    ok(man.files[0]?.name === "ExSIEMAgent.exe",
      `and that file is the EXECUTABLE, not the .js runtime compiled inside it (${man.files[0]?.name})`);
    ok(man.files[0]?.name === SEA_MANIFEST_FILENAME,
      "named by the shared constant, so the download path and the swap target cannot drift apart");
    ok(man.files[0]?.sha256 === sha256(bytes) && man.files[0]?.size === bytes.length,
      "with the real hash and size of the built executable");
    ok(!RUNTIME_JS.includes(man.files[0]?.name as any),
      "and it is NOT one of the .js files — swapping those would change nothing an .exe agent runs");

    // Signed, and verifiable BY THE AGENT'S OWN CODE. The canonical form is
    // implemented twice — once in server/agentVersion.ts, once in
    // agent/exsiem-selfupdate.js — and a drift between them would silently
    // disable end-to-end verification for every operator who provisioned a token.
    ok(typeof man.signature === "string" && man.signature.length === 64, "the manifest is signed");
    const { effectiveManifestVerifyToken } = await import("../server/activeResponse");
    ok(verifyManifestSignature(man, effectiveManifestVerifyToken()),
      "and the AGENT's verifier accepts the SERVER's signature over the SEA manifest");
    ok(!verifyManifestSignature({ ...man, version: "0.0.1" }, effectiveManifestVerifyToken()),
      "while a manifest whose version was altered in flight is rejected");
    // …and the Ed25519 signature beside the HMAC, verifiable with the public
    // key alone (the pinned serverSigningKey), through the same agent module.
    const { agentSigningPublicKeyBase64 } = await import("../server/agentSigning");
    ok(verifyManifestEd25519(man, agentSigningPublicKeyBase64()).ok === true,
      "the AGENT's Ed25519 verifier accepts the SERVER's signature over the SEA manifest with the public key");
    ok(!verifyManifestEd25519({ ...man, version: "0.0.1" }, agentSigningPublicKeyBase64()).ok,
      "and rejects the altered one");
    ok(canonicalManifest(man.version, man.files).startsWith(`${AGENT_VERSION}\n`),
      "the canonical form starts with the version, as the agent expects");

    const empty = buildAgentSeaManifest(null);
    ok(empty.files.length === 0,
      "a server that has not built the executable yet offers NO files — never a hash for bytes it cannot serve");
    ok(typeof empty.signature === "string" && empty.signature.length === 64,
      "and the empty manifest is signed too, so the agent's verification path is the same either way");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// ───────────────────────────── 3. the module: empty, forced, and running-image
console.log("\n3. the upgrade module refuses to pretend");
{
  function harness(o: {
    files: Record<string, string>;
    serverVersion?: string;
    enabled?: boolean;
    installFiles?: Record<string, string>;
    fs?: any;
  }) {
    const root = mkdtempSync(join(tmpdir(), "exsiem-remupd-"));
    const installDir = join(root, "install");
    const real = requireCjs("fs");
    real.mkdirSync(installDir, { recursive: true });
    for (const [n, c] of Object.entries(o.installFiles ?? {})) real.writeFileSync(join(installDir, n), c);
    const version = o.serverVersion ?? "99.0.0";
    const files = Object.entries(o.files).map(([name, content]) => ({
      name, sha256: sha256(content), size: Buffer.byteLength(content),
    }));
    const events: any[] = [];
    let restarts = 0;
    const su = createSelfUpdate({
      fs: o.fs,
      currentVersion: "1.0.0",
      installDir,
      stagingDir: join(root, "staging"),
      backupDir: join(root, "backup"),
      markerPath: join(root, "upgrade.marker"),
      enabled: o.enabled ?? true,
      verifyToken: null,
      allowUnsignedUpgrade: true,
      fetchManifest: async () => ({ version, files, signature: "unsigned" }),
      downloadFile: async (name: string, dest: string) => real.writeFileSync(dest, o.files[name]),
      emit: (e: any) => events.push(e),
      restart: () => { restarts++; },
    });
    return {
      su, root, installDir, events,
      restarts: () => restarts,
      read: (n: string) => (real.existsSync(join(installDir, n)) ? real.readFileSync(join(installDir, n), "utf8") : null),
      marker: () => (real.existsSync(join(root, "upgrade.marker")) ? JSON.parse(real.readFileSync(join(root, "upgrade.marker"), "utf8")) : null),
      cleanup: () => { try { real.rmSync(root, { recursive: true, force: true }); } catch {} },
    };
  }

  // (a) a newer version with nothing in it is not an upgrade
  {
    const h = harness({ files: {} });
    const r = await h.su.check();
    ok(r.status === "no-files",
      `a manifest advertising a newer version but listing no files is refused, not "applied" (got ${r.status})`);
    ok(h.marker() === null, "no upgrade marker is written for it");
    ok(h.restarts() === 0, "and the agent does not restart into the same code claiming a new version");
    ok(h.events.some((e) => e.metadata?.event === "no-files" && e.level === "warn"),
      "the refusal is reported, not silent — an operator waiting on a fleet update must be able to see why");
    h.cleanup();
  }

  // (b) an operator's Update skips the TIMER switch and nothing else
  {
    const h = harness({ files: { "probe.txt": "new" }, enabled: false });
    const off = await h.su.check();
    ok(off.status === "disabled", "with auto-upgrade off, the unattended check does nothing");
    ok(h.read("probe.txt") === null, "and nothing is swapped");
    const forced = await h.su.check({ force: true });
    ok(forced.status === "applied",
      `an operator-issued update runs on the same agent (got ${forced.status})`);
    ok(h.read("probe.txt") === "new", "and it actually swaps the file in");
    h.cleanup();
  }

  // (c) force does NOT waive verification
  {
    const root = mkdtempSync(join(tmpdir(), "exsiem-remupd-sig-"));
    const real = requireCjs("fs");
    real.mkdirSync(join(root, "install"), { recursive: true });
    const events: any[] = [];
    const su = createSelfUpdate({
      currentVersion: "1.0.0",
      installDir: join(root, "install"), stagingDir: join(root, "s"),
      backupDir: join(root, "b"), markerPath: join(root, "m"),
      enabled: false,
      verifyToken: () => "the-operators-real-key",
      allowUnsignedUpgrade: false,
      fetchManifest: async () => ({ version: "99.0.0", files: [{ name: "probe.txt", sha256: sha256("x"), size: 1 }], signature: "0".repeat(64) }),
      downloadFile: async () => { throw new Error("must not download"); },
      emit: (e: any) => events.push(e),
      restart: () => {},
    });
    const r = await su.check({ force: true });
    ok(r.status === "verify-failed" && r.reason === "signature",
      `a forced update still refuses a manifest that fails signature verification (got ${r.status}/${r.reason})`);
    rmSync(root, { recursive: true, force: true });
  }

  // (d) Windows will not let a RUNNING executable be overwritten
  {
    const real = requireCjs("fs");
    // An fs that behaves like Windows towards a RUNNING image: it cannot be
    // overwritten — not by rename and not by write — but it CAN be renamed
    // aside. Both halves matter. Blocking only rename would let a copy-based
    // fallback quietly succeed here and fail on a real endpoint, which is the
    // whole class of defect this file exists to keep out.
    let refusedOverwrites = 0;
    const running = (pth: string) => pth.endsWith("ExSIEMAgent.exe") && real.existsSync(pth);
    const busy = (op: string) => { const e: any = new Error(`EBUSY: resource busy or locked, ${op}`); e.code = "EBUSY"; return e; };
    const winFs = {
      ...real,
      renameSync: (src: string, dst: string) => {
        if (running(dst)) { refusedOverwrites++; throw busy("rename"); }
        return real.renameSync(src, dst);
      },
      writeFileSync: (pth: string, data: any, opts?: any) => {
        if (running(pth)) { refusedOverwrites++; throw busy("open"); }
        return real.writeFileSync(pth, data, opts);
      },
    };
    const h = harness({
      fs: winFs,
      files: { "ExSIEMAgent.exe": "NEW-EXECUTABLE" },
      installFiles: { "ExSIEMAgent.exe": "OLD-EXECUTABLE" },
    });
    const r = await h.su.check();
    ok(r.status === "applied", `the upgrade completes on a Windows-like filesystem (got ${r.status})`);
    ok(refusedOverwrites > 0, "the test actually exercised the refusal it is about");
    ok(h.read("ExSIEMAgent.exe") === "NEW-EXECUTABLE",
      "the NEW executable ends up under the name the scheduled task launches");

    const displaced = (h.marker()?.displaced ?? []) as string[];
    ok(displaced.length === 1, `the old image is recorded as displaced (${JSON.stringify(displaced)})`);
    ok(displaced[0] && real.existsSync(displaced[0]) && real.readFileSync(displaced[0], "utf8") === "OLD-EXECUTABLE",
      "and still on disk — it is what a rollback restores from until the new one boots healthy");

    // Confirming a healthy boot is what makes it safe to delete.
    const su2 = createSelfUpdate({
      fs: winFs, currentVersion: "99.0.0",
      installDir: h.installDir, stagingDir: join(h.root, "staging"),
      backupDir: join(h.root, "backup"), markerPath: join(h.root, "upgrade.marker"),
      enabled: true, fetchManifest: async () => ({}), downloadFile: async () => {},
      emit: () => {}, restart: () => {},
    });
    const c = su2.confirmUpgrade();
    ok(c.status === "confirmed", `the new version confirms healthy (got ${c.status})`);
    ok(!real.existsSync(displaced[0]),
      "and only THEN is the 80 MB previous executable removed");
    h.cleanup();
  }
}

// ───────────────────────────── 3b. the exit code that decides whether the
//                                    endpoint has an agent afterwards
console.log("\n3b. after an upgrade the agent exits the way its supervisor expects");
{
  // The units and tasks the installers ship restart a FAILED process, never a
  // clean one. So supervised means exit 75; unsupervised means exit 0 and a
  // message. Windows is the case that was wrong: its scheduled task cannot
  // easily hand the process an environment variable, so it set neither signal
  // and every Windows agent exited 0 after upgrading — the task saw a clean run,
  // did not restart it, and the endpoint had no agent until the next reboot.
  ok(isSupervised("win32", {}) === true,
    "a Windows agent counts as supervised: its only supported deployment IS the scheduled task");
  ok(isSupervised("linux", {}) === false,
    "a bare Linux run does not — it is told to restart itself instead");
  ok(isSupervised("linux", { INVOCATION_ID: "abc" }) === true, "systemd's INVOCATION_ID is honoured");
  ok(isSupervised("darwin", { EXSIEM_SERVICE_MANAGED: "1" }) === true, "so is the installer's explicit flag");
  ok(isSupervised("win32", { EXSIEM_SERVICE_MANAGED: "0" }) === false,
    "and someone running the agent by hand on Windows can opt out");
}

// ───────────────────────────── 4. a real agent, commanded to update
console.log("\n4. a real agent process performs an operator-issued update");

interface Mock {
  actionsPolled: number;
  reported: { status: string; message: string } | null;
  handedAction: boolean;
  upgradeFile: { name: string; content: string };
  manifestVersion: string;
}

function startMock(state: Mock) {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = (req.url ?? "").split("?")[0];
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const json = (o: any, code = 200) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
      if (url === "/api/agents/register") return json({ agentId: "mock-agent-1", status: "registered" });
      if (url === "/api/agents/heartbeat") return json({ ok: true });
      if (url === "/api/agents/config") return json({ config: {} });
      if (url === "/api/agents/actions/pending") {
        state.actionsPolled++;
        if (state.handedAction) return json({ actions: [] });
        state.handedAction = true;
        return json({ actions: [{ id: "act-1", actionType: "upgrade_agent", params: {}, reason: "gate", createdAt: new Date().toISOString(), ttlSecs: 900 }] });
      }
      if (url.startsWith("/api/agents/actions/") && url.endsWith("/result")) {
        try { const p = JSON.parse(body || "{}"); state.reported = { status: p.status, message: p.result?.message ?? "" }; } catch {}
        return json({ ok: true });
      }
      if (url === "/api/agents/version") {
        const c = state.upgradeFile.content;
        return json({
          version: state.manifestVersion,
          files: [{ name: state.upgradeFile.name, sha256: sha256(c), size: Buffer.byteLength(c) }],
          signature: "unsigned",
        });
      }
      if (url === `/downloads/agent/${state.upgradeFile.name}`) {
        res.writeHead(200, { "Content-Type": "text/plain" });
        return res.end(state.upgradeFile.content);
      }
      return json({});
    });
  });
  return new Promise<{ port: number; close: () => Promise<void> }>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve({
      port: (server.address() as any).port,
      close: () => new Promise<void>((r) => server.close(() => r())),
    }));
  });
}

function installedAgentDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-remupd-agent-"));
  for (const name of RUNTIME_JS) copyFileSync(join(AGENT_SRC, name), join(dir, name));
  return dir;
}

async function runAgent(env: Record<string, string>, mockPort: number, dir: string, waitMs: number) {
  const child: ChildProcess = spawn(process.execPath, ["exsiem-agent.js"], {
    cwd: dir,
    env: {
      ...process.env,
      EXSIEM_URL: `http://127.0.0.1:${mockPort}`,
      EXSIEM_API_KEY: "exs_testonlykey_notasecret",
      EXSIEM_AGENT_NAME: "remote-upgrade-probe",
      HEARTBEAT_INTERVAL: "2",
      ACTION_POLL_SECS: "1",          // clamped to 10s by the agent
      ALLOW_UNSIGNED_UPGRADE: "true", // the trust gate has its own coverage above
      EXSIEM_SERVICE_MANAGED: "1",    // pretend a service manager, as the task does
      ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false",
      ENABLE_ROOTCHECK: "false", ENABLE_NETWORK_MONITOR: "false",
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "";
  child.stdout?.on("data", (d) => { out += d.toString(); });
  child.stderr?.on("data", (d) => { out += d.toString(); });
  const exitCode = await new Promise<number | null>((resolve) => {
    const t = setTimeout(() => { try { child.kill("SIGKILL"); } catch {} resolve(null); }, waitMs);
    child.on("exit", (code) => { clearTimeout(t); resolve(code); });
  });
  return { out, exitCode };
}

{
  const state: Mock = {
    actionsPolled: 0, reported: null, handedAction: false,
    manifestVersion: "99.0.0",
    upgradeFile: { name: "upgrade-probe.txt", content: "delivered-by-remote-upgrade" },
  };
  const mock = await startMock(state);
  const dir = installedAgentDir();
  try {
    // ACTIVE RESPONSE IS OFF — its default. If updating required it, this whole
    // section would time out with actionsPolled at 0, which is precisely the
    // product failure it exists to prevent: no fleet can be patched from the
    // console without first arming its most dangerous capability.
    const { out, exitCode } = await runAgent({ ENABLE_ACTIVE_RESPONSE: "false" }, mock.port, dir, 45_000);

    ok(state.actionsPolled > 0,
      `the agent polls for commands with active response OFF (${state.actionsPolled} polls) — remote upgrade is its own capability`);
    ok(state.reported?.status === "completed",
      `it reports the update completed (got ${state.reported?.status ?? "<nothing reported>"}: ${state.reported?.message ?? ""})`);
    ok(existsSync(join(dir, "upgrade-probe.txt")) &&
       readFileSync(join(dir, "upgrade-probe.txt"), "utf8") === state.upgradeFile.content,
      "the file the server signed is actually on disk in the install directory");
    ok(exitCode === 75,
      `and the agent exits 75 (EX_TEMPFAIL) so its supervisor restarts it into the new version (got ${exitCode})`);
    ok(/RemoteUpg:\s*ENABLED/.test(out), "the startup banner says the capability is on");
    if (process.env.EXSIEM_GATE_DEBUG) console.log(out.split("\n").filter((l) => /upgrade|sha256|Update/i.test(l)).join("\n"));
  } finally {
    await mock.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log("\n5. an agent with the capability turned off says so, rather than going quiet");
{
  const state: Mock = {
    actionsPolled: 0, reported: null, handedAction: false,
    manifestVersion: "99.0.0",
    upgradeFile: { name: "upgrade-probe.txt", content: "must-not-be-delivered" },
  };
  const mock = await startMock(state);
  const dir = installedAgentDir();
  try {
    // Both capabilities off. The queue is still read — an uninstall is always
    // permitted and has to be able to arrive (it used not to be read at all,
    // so a decommissioned agent could never be removed) — and the update it
    // finds there is REFUSED and reported as such, not left to expire unsaid.
    const both = await runAgent(
      { ENABLE_ACTIVE_RESPONSE: "false", ENABLE_REMOTE_UPGRADE: "false" },
      mock.port, dir, 25_000,
    );
    ok(state.actionsPolled > 0,
      `with both capabilities off the agent still reads its command queue (${state.actionsPolled})`);
    ok(!existsSync(join(dir, "upgrade-probe.txt")), "and nothing is swapped into the install directory");
    ok(state.reported?.status === "failed" && /remote upgrade is disabled/.test(state.reported?.message ?? ""),
      `and the update is reported refused, with the reason (${state.reported?.status ?? "<nothing reported>"}: ${state.reported?.message ?? ""})`);
    ok(/RemoteUpg:\s*disabled/.test(both.out), "the banner says the capability is off");
  } finally {
    await mock.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} agent-remote-upgrade: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }
