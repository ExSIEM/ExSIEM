/**
 * Agent signed self-upgrade tests
 *
 * Exercises agent/exsiem-selfupdate.js with an injected fetch/download/restart
 * and REAL temp install/staging/backup dirs on disk (so the staging→verify→
 * backup→swap→marker→restart pipeline is exercised end to end without touching
 * the running process). Covers:
 *  - semver comparator (>, <, =, prerelease-ish)
 *  - manifest fetch + per-file sha256 verify (pass → swap; fail → abort, no swap)
 *  - the optional shared-token signature verification path (pass / fail)
 *  - staging → backup(old) → swap(new) ordering + in-progress marker
 *  - all-or-nothing: one bad file among many aborts the whole upgrade
 *  - rollback-on-failed-start marker logic (onStartup attempts → rollback)
 *  - confirmUpgrade commits (clears marker + backup)
 *  - disabled-by-default gate (no fetch, no swap)
 *  - never throws (fetch/download errors surface as {status:'error'})
 *
 * Same standalone style as tests/agent-queue.test.ts.
 */

import { createRequire } from "module";
import { createHash, createHmac } from "crypto";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const requireCjs = createRequire(import.meta.url);
const {
  createSelfUpdate,
  compareVersions,
  isNewerVersion,
  canonicalManifest,
  verifyManifestSignature,
  isSafeName,
} = requireCjs("../agent/exsiem-selfupdate.js");

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

// ── Harness ───────────────────────────────────────────────────────────────────
// Builds a self-update instance over real temp dirs. `serverFiles` maps a
// runtime filename to the bytes the "server" would serve; the manifest is
// derived from it (with correct sha256s unless we deliberately corrupt one).
interface HarnessOpts {
  currentVersion?: string;
  serverVersion?: string;
  serverFiles: Record<string, string>;
  installFiles?: Record<string, string>;   // seed the install dir ("old" content)
  corruptSha?: string;                       // filename whose manifest sha256 is wrong
  enabled?: boolean;
  verifyToken?: string | null;
  // Local waiver of the signature requirement. The pipeline cases below run
  // unsigned to exercise staging/swap/rollback, so the harness waives it for
  // them unless a case says otherwise; the trust-gate section sets it false.
  allowUnsignedUpgrade?: boolean;
  signWith?: string | null;                  // server secret used to sign the manifest
  fetchThrows?: boolean;
  extraManifestFiles?: any[];                // append raw (possibly invalid) entries
}

function makeHarness(o: HarnessOpts) {
  const root = mkdtempSync(join(tmpdir(), "exsiem-upd-"));
  const installDir = join(root, "install");
  const stagingDir = join(root, "staging");
  const backupDir = join(root, "backup");
  const markerPath = join(root, "upgrade.marker");
  mkdirSync(installDir, { recursive: true });
  for (const [name, content] of Object.entries(o.installFiles ?? {})) {
    writeFileSync(join(installDir, name), content);
  }

  const version = o.serverVersion ?? "1.9.0";
  const files = Object.entries(o.serverFiles).map(([name, content]) => ({
    name,
    sha256: name === o.corruptSha ? "deadbeef".repeat(8) : sha256(content),
    size: Buffer.byteLength(content),
  }));
  const allFiles = [...files, ...(o.extraManifestFiles ?? [])];
  const signature = o.signWith
    ? createHmac("sha256", o.signWith).update(canonicalManifest(version, allFiles), "utf8").digest("hex")
    : "unsigned";
  const manifest = { version, files: allFiles, signature };

  const events: any[] = [];
  let restarts = 0;

  const su = createSelfUpdate({
    currentVersion: o.currentVersion ?? "1.8.0",
    installDir, stagingDir, backupDir, markerPath,
    enabled: o.enabled ?? true,
    verifyToken: o.verifyToken ?? null,
    allowUnsignedUpgrade: o.allowUnsignedUpgrade ?? (o.verifyToken == null),
    fetchManifest: async () => {
      if (o.fetchThrows) throw new Error("network down");
      return manifest;
    },
    downloadFile: async (name: string, destPath: string) => {
      const content = o.serverFiles[name];
      if (content === undefined) throw new Error(`no server file ${name}`);
      writeFileSync(destPath, content);
    },
    emit: (ev: any) => events.push(ev),
    restart: () => { restarts++; },
    now: () => new Date("2026-07-03T00:00:00.000Z"),
  });

  return {
    su, root, installDir, stagingDir, backupDir, markerPath, manifest, events,
    restarts: () => restarts,
    readInstall: (n: string) => (existsSync(join(installDir, n)) ? readFileSync(join(installDir, n), "utf8") : null),
    readBackup: (n: string) => (existsSync(join(backupDir, n)) ? readFileSync(join(backupDir, n), "utf8") : null),
    markerExists: () => existsSync(markerPath),
    readMarker: () => (existsSync(markerPath) ? JSON.parse(readFileSync(markerPath, "utf8")) : null),
    stagingExists: () => existsSync(stagingDir),
    cleanup: () => { try { rmSync(root, { recursive: true, force: true }); } catch {} },
    eventKinds: () => events.map((e) => e.metadata?.event),
  };
}

async function main() {
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Agent Signed Self-Upgrade Tests");
  console.log("═══════════════════════════════════════════════════════════════");

  // ── semver comparator ─────────────────────────────────────────────────────
  section("semver comparator");
  assert(compareVersions("1.9.0", "1.8.0") === 1, "1.9.0 > 1.8.0");
  assert(compareVersions("1.8.0", "1.9.0") === -1, "1.8.0 < 1.9.0");
  assert(compareVersions("1.8.0", "1.8.0") === 0, "1.8.0 == 1.8.0");
  assert(compareVersions("1.10.0", "1.9.0") === 1, "1.10.0 > 1.9.0 (numeric, not lexical)");
  assert(compareVersions("2.0.0", "1.99.99") === 1, "major beats minor/patch");
  assert(compareVersions("1.8.1", "1.8.0") === 1, "patch bump newer");
  assert(compareVersions("1.8.0", "1.8.0-rc1") === 1, "release beats its prerelease");
  assert(compareVersions("1.8.0-rc1", "1.8.0") === -1, "prerelease older than release");
  assert(compareVersions("1.8.0-rc2", "1.8.0-rc1") === 1, "prerelease identifiers compared");
  assert(compareVersions("v1.9.0", "1.8.0") === 1, "leading v tolerated");
  assert(isNewerVersion("1.9.0", "1.8.0") === true, "isNewerVersion true when server newer");
  assert(isNewerVersion("1.8.0", "1.8.0") === false, "isNewerVersion false when equal");
  assert(isNewerVersion("1.7.0", "1.8.0") === false, "isNewerVersion false when server older");

  // ── isSafeName ────────────────────────────────────────────────────────────
  section("manifest filename safety");
  assert(isSafeName("exsiem-agent.js") === true, "plain runtime name ok");
  assert(isSafeName("sca-policies/linux-baseline.json") === true, "subdir name ok");
  assert(isSafeName("../etc/passwd") === false, "parent traversal rejected");
  assert(isSafeName("/etc/passwd") === false, "absolute path rejected");
  assert(isSafeName("a\\b.js") === false, "backslash rejected");
  assert(isSafeName("") === false, "empty rejected");

  // ── happy path: fetch → verify → backup(old) → swap(new) → marker → restart ─
  section("verified upgrade applies (stage→backup→swap→marker→restart)");
  {
    const h = makeHarness({
      serverFiles: { "exsiem-agent.js": "NEW v1.9.0 code", "exsiem-spool.js": "NEW spool" },
      installFiles: { "exsiem-agent.js": "OLD v1.8.0 code", "exsiem-spool.js": "OLD spool" },
    });
    const r = await h.su.check();
    assert(r.status === "applied", "status applied");
    assert(r.toVersion === "1.9.0" && r.fromVersion === "1.8.0", "reports old→new versions");
    assert(h.readInstall("exsiem-agent.js") === "NEW v1.9.0 code", "install dir has NEW content after swap");
    assert(h.readInstall("exsiem-spool.js") === "NEW spool", "second file also swapped");
    assert(h.readBackup("exsiem-agent.js") === "OLD v1.8.0 code", "backup dir holds the OLD content (backup before swap)");
    assert(h.markerExists(), "in-progress marker written");
    const m = h.readMarker();
    assert(m.fromVersion === "1.8.0" && m.toVersion === "1.9.0", "marker records from/to versions");
    assert(!h.stagingExists(), "staging dir cleaned after swap");
    assert(h.restarts() === 1, "restart invoked exactly once");
    const kinds = h.eventKinds();
    assert(kinds.includes("available") && kinds.includes("staged") && kinds.includes("applied"),
      "emitted available + staged + applied events");
    h.cleanup();
  }

  // ── dry-run: swap happens, restart does NOT (used by the on-box real run) ──
  section("dry-run swaps but does not restart");
  {
    const h = makeHarness({
      serverFiles: { "exsiem-agent.js": "NEW" },
      installFiles: { "exsiem-agent.js": "OLD" },
    });
    const r = await h.su.check({ dryRun: true });
    assert(r.status === "applied", "dry-run still applies the swap");
    assert(h.readInstall("exsiem-agent.js") === "NEW", "file swapped under dry-run");
    assert(h.restarts() === 0, "restart NOT called under dry-run");
    h.cleanup();
  }

  // ── sha256 mismatch → abort, NO swap ──────────────────────────────────────
  section("sha256 mismatch aborts with no swap");
  {
    const h = makeHarness({
      serverFiles: { "exsiem-agent.js": "NEW code" },
      installFiles: { "exsiem-agent.js": "OLD code" },
      corruptSha: "exsiem-agent.js",
    });
    const r = await h.su.check();
    assert(r.status === "verify-failed" && r.reason === "sha256", "status verify-failed (sha256)");
    assert(h.readInstall("exsiem-agent.js") === "OLD code", "install dir UNCHANGED after failed verify");
    assert(!h.markerExists(), "no marker written on verify failure");
    assert(!h.stagingExists(), "staging cleaned on verify failure");
    assert(h.restarts() === 0, "no restart on verify failure");
    assert(h.eventKinds().includes("verify-failure"), "verify-failure event emitted");
    h.cleanup();
  }

  // ── all-or-nothing: one bad file among several aborts the whole upgrade ────
  section("all-or-nothing (one bad file aborts everything)");
  {
    const h = makeHarness({
      serverFiles: { "exsiem-agent.js": "NEW A", "exsiem-spool.js": "NEW B", "exsiem-actions.js": "NEW C" },
      installFiles: { "exsiem-agent.js": "OLD A", "exsiem-spool.js": "OLD B", "exsiem-actions.js": "OLD C" },
      corruptSha: "exsiem-actions.js", // last file corrupt
    });
    const r = await h.su.check();
    assert(r.status === "verify-failed", "aborts on the one corrupt file");
    assert(h.readInstall("exsiem-agent.js") === "OLD A", "first file NOT swapped");
    assert(h.readInstall("exsiem-spool.js") === "OLD B", "second file NOT swapped");
    assert(h.readInstall("exsiem-actions.js") === "OLD C", "corrupt file NOT swapped");
    assert(h.readBackup("exsiem-agent.js") === null, "nothing backed up (abort before backup)");
    h.cleanup();
  }

  // ── invalid manifest entry (unsafe name) aborts ───────────────────────────
  section("unsafe manifest entry aborts");
  {
    const h = makeHarness({
      serverFiles: { "exsiem-agent.js": "NEW" },
      installFiles: { "exsiem-agent.js": "OLD" },
      extraManifestFiles: [{ name: "../evil.js", sha256: "00", size: 1 }],
    });
    const r = await h.su.check();
    assert(r.status === "verify-failed" && r.reason === "bad-entry", "rejects a traversal filename");
    assert(h.readInstall("exsiem-agent.js") === "OLD", "no swap when any entry is unsafe");
    h.cleanup();
  }

  // ── trust gate: an unsigned manifest is refused by default ────────────────
  // The sha256 per file comes from the same server that serves the files, and
  // enableAutoUpgrade is server-pushable, so accepting an unsigned manifest let
  // a compromised/impersonating server ship root JavaScript fleet-wide. Mirror
  // of the kernel-telemetry sidecar's fail-closed rule (2.617.0).
  section("unsigned manifest: fail closed without a token");
  {
    const h = makeHarness({
      serverFiles: { "exsiem-agent.js": "NEW" }, installFiles: { "exsiem-agent.js": "OLD" },
      verifyToken: null, allowUnsignedUpgrade: false,
    });
    const r = await h.su.check();
    assert(r.status === "verify-failed" && r.reason === "no-verify-token", "status verify-failed / no-verify-token");
    assert(h.readInstall("exsiem-agent.js") === "OLD", "install dir UNCHANGED");
    assert(!h.markerExists() && !h.stagingExists() && h.restarts() === 0, "no marker, no staging, no restart");
    const ev = h.events.find((e) => e.metadata?.reason === "no-verify-token");
    assert(!!ev && ev.level === "error" && /UPDATE_VERIFY_TOKEN/.test(ev.message) && /allowUnsignedUpgrade/.test(ev.message),
      "refusal is LOUD and names both the token setting and the local waiver");
    h.cleanup();
  }
  section("unsigned manifest: explicit local waiver proceeds, with a warning");
  {
    const h = makeHarness({
      serverFiles: { "exsiem-agent.js": "NEW" }, installFiles: { "exsiem-agent.js": "OLD" },
      verifyToken: null, allowUnsignedUpgrade: true,
    });
    const r = await h.su.check();
    assert(r.status === "applied", "upgrade proceeds under allowUnsignedUpgrade=true");
    assert(h.readInstall("exsiem-agent.js") === "NEW", "install dir swapped");
    const ev = h.events.find((e) => e.metadata?.event === "verify-skipped");
    assert(!!ev && ev.level === "warn", "a verify-skipped WARNING is emitted on every unsigned upgrade");
    h.cleanup();
  }
  section("the waiver and the token are never remote-pushable");
  {
    const agentSrc = readFileSync(new URL("../agent/exsiem-agent.js", import.meta.url), "utf8");
    const keys = /REMOTE_CONFIG_KEYS\s*=\s*\[([\s\S]*?)\];/.exec(agentSrc)?.[1] ?? "";
    assert(!/"allowUnsignedUpgrade"/.test(keys), "allowUnsignedUpgrade is NOT in REMOTE_CONFIG_KEYS");
    assert(!/"updateVerifyToken"/.test(keys), "updateVerifyToken is NOT in REMOTE_CONFIG_KEYS");
    assert(/allowUnsignedUpgrade: \(\) => config\.allowUnsignedUpgrade/.test(agentSrc), "the agent wires allowUnsignedUpgrade from LOCAL config");
    const su = readFileSync(new URL("../agent/exsiem-selfupdate.js", import.meta.url), "utf8");
    assert(!/if \(token && !verifyManifestSignature/.test(su), "the optional `if (token && …)` verification is gone");
  }

  // ── shared-token signature verification (pass / fail) ──────────────────────
  section("optional signature verification path");
  {
    const secret = "server-signing-secret";
    // helper checks
    const good = makeHarness({ serverFiles: { "exsiem-agent.js": "NEW" }, installFiles: { "exsiem-agent.js": "OLD" }, signWith: secret, verifyToken: secret });
    assert(verifyManifestSignature(good.manifest, secret) === true, "verifyManifestSignature true with matching token");
    assert(verifyManifestSignature(good.manifest, "wrong-secret") === false, "verifyManifestSignature false with wrong token");
    const r = await good.su.check();
    assert(r.status === "applied", "upgrade proceeds when signature verifies");
    good.cleanup();

    const bad = makeHarness({ serverFiles: { "exsiem-agent.js": "NEW" }, installFiles: { "exsiem-agent.js": "OLD" }, signWith: "OTHER-secret", verifyToken: secret });
    const r2 = await bad.su.check();
    assert(r2.status === "verify-failed" && r2.reason === "signature", "upgrade aborts when signature mismatches the token");
    assert(bad.readInstall("exsiem-agent.js") === "OLD", "no swap on signature failure");
    bad.cleanup();
  }

  // ── disabled-by-default gate ───────────────────────────────────────────────
  section("disabled gate");
  {
    let fetched = false;
    const su = createSelfUpdate({
      currentVersion: "1.8.0",
      installDir: mkdtempSync(join(tmpdir(), "exsiem-upd-off-")),
      stagingDir: join(tmpdir(), "s"), backupDir: join(tmpdir(), "b"), markerPath: join(tmpdir(), "m"),
      enabled: false,
      fetchManifest: async () => { fetched = true; return { version: "1.9.0", files: [], signature: "x" }; },
      downloadFile: async () => {},
    });
    const r = await su.check();
    assert(r.status === "disabled", "disabled → status disabled");
    assert(fetched === false, "disabled → manifest never fetched");
  }

  // ── up-to-date (no newer version) ─────────────────────────────────────────
  section("up-to-date");
  {
    const h = makeHarness({ serverVersion: "1.8.0", serverFiles: { "exsiem-agent.js": "SAME" }, installFiles: { "exsiem-agent.js": "SAME" } });
    const r = await h.su.check();
    assert(r.status === "up-to-date", "same version → up-to-date, no swap");
    assert(h.restarts() === 0, "no restart when up-to-date");
    h.cleanup();
  }

  // ── never throws (fetch error surfaces as status:error) ───────────────────
  section("never throws");
  {
    const h = makeHarness({ serverFiles: { "exsiem-agent.js": "NEW" }, installFiles: { "exsiem-agent.js": "OLD" }, fetchThrows: true });
    let threw = false;
    let r: any;
    try { r = await h.su.check(); } catch { threw = true; }
    assert(!threw, "check() does not throw on a network error");
    assert(r.status === "error", "returns {status:error} instead");
    assert(h.readInstall("exsiem-agent.js") === "OLD", "no swap on fetch error");
    h.cleanup();
  }

  // ── rollback marker lifecycle (onStartup / confirmUpgrade) ─────────────────
  section("rollback-on-failed-start marker logic");
  {
    // First apply a real upgrade so we have a marker + backup on disk, but keep
    // the "running" version as the OLD one to simulate the new binaries failing
    // to actually take over.
    const h = makeHarness({
      currentVersion: "1.8.0",
      serverFiles: { "exsiem-agent.js": "NEW v1.9.0" },
      installFiles: { "exsiem-agent.js": "OLD v1.8.0" },
    });
    await h.su.check();
    assert(h.markerExists(), "marker present after apply");
    assert(h.readInstall("exsiem-agent.js") === "NEW v1.9.0", "install has NEW after apply");

    // A separate instance whose currentVersion is STILL 1.8.0 (the process that
    // boots is not the target version) → onStartup should roll back immediately.
    const boot = createSelfUpdate({
      currentVersion: "1.8.0",
      installDir: h.installDir, stagingDir: h.stagingDir, backupDir: h.backupDir, markerPath: h.markerPath,
      enabled: true,
      fetchManifest: async () => h.manifest,
      downloadFile: async () => {},
      emit: () => {},
      restart: () => {},
    });
    const rb = boot.onStartup();
    assert(rb.status === "rolled-back", "onStartup rolls back when running version != target");
    assert(h.readInstall("exsiem-agent.js") === "OLD v1.8.0", "install RESTORED from backup on rollback");
    assert(!h.markerExists(), "marker cleared after rollback");
    h.cleanup();
  }

  section("confirmUpgrade commits a healthy upgrade");
  {
    const h = makeHarness({
      currentVersion: "1.9.0", // this process IS the new version
      serverFiles: { "exsiem-agent.js": "NEW v1.9.0" },
      installFiles: { "exsiem-agent.js": "OLD" },
    });
    // Hand-write a marker as if a prior 1.8.0 process applied the upgrade.
    writeFileSync(h.markerPath, JSON.stringify({ fromVersion: "1.8.0", toVersion: "1.9.0", files: ["exsiem-agent.js"], attempts: 0 }));
    // Seed a backup so we can confirm it gets cleared.
    mkdirSync(h.backupDir, { recursive: true });
    writeFileSync(join(h.backupDir, "exsiem-agent.js"), "OLD");

    const s1 = h.su.onStartup();
    assert(s1.status === "pending-confirm" && s1.attempts === 1, "onStartup on the target version → pending-confirm (attempt 1)");
    const c = h.su.confirmUpgrade();
    assert(c.status === "confirmed" && c.version === "1.9.0", "confirmUpgrade commits");
    assert(!h.markerExists(), "marker cleared after confirm");
    assert(h.readBackup("exsiem-agent.js") === null, "backup cleaned after confirm");
    h.cleanup();
  }

  section("onStartup rolls back after too many failed boots of the target");
  {
    const h = makeHarness({
      currentVersion: "1.9.0", // target version, but it keeps 'failing' (never confirms)
      serverFiles: { "exsiem-agent.js": "NEW" },
      installFiles: { "exsiem-agent.js": "NEW" },
    });
    writeFileSync(h.markerPath, JSON.stringify({ fromVersion: "1.8.0", toVersion: "1.9.0", files: ["exsiem-agent.js"], attempts: 0 }));
    mkdirSync(h.backupDir, { recursive: true });
    writeFileSync(join(h.backupDir, "exsiem-agent.js"), "OLD-restored");
    let last: any;
    for (let i = 0; i < 4; i++) last = h.su.onStartup(); // MAX_START_ATTEMPTS = 3
    assert(last.status === "rolled-back", "after >3 boots without confirm → rollback");
    assert(h.readInstall("exsiem-agent.js") === "OLD-restored", "install restored from backup on attempt-exhaustion rollback");
    assert(!h.markerExists(), "marker cleared after attempt-exhaustion rollback");
    h.cleanup();
  }

  // ── canonicalManifest determinism (server/agent must agree) ───────────────
  section("canonicalManifest is order-independent");
  {
    const a = canonicalManifest("1.9.0", [{ name: "b.js", sha256: "22" }, { name: "a.js", sha256: "11" }]);
    const b = canonicalManifest("1.9.0", [{ name: "a.js", sha256: "11" }, { name: "b.js", sha256: "22" }]);
    assert(a === b, "canonical form sorts by name (input order irrelevant)");
    assert(a === "1.9.0\na.js:11\nb.js:22", "canonical form shape matches server");
  }

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailed assertions:");
    failures.forEach((f) => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All agent self-upgrade tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
