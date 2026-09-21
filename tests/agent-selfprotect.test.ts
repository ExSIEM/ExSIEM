/**
 * Agent Self-Protection / Anti-Tamper Tests
 *
 * Exercises agent/exsiem-selfprotect.js — the endpoint agent's tamper-EVIDENCE
 * layer — with a fully injected in-memory filesystem, hashFile, clock, and the
 * upgrade-marker / service-managed probes, so no live host state is needed:
 *
 *  - runtime-integrity baseline: first run silent (baseline seeded, no events);
 *    a modified / added / removed runtime .js is a HIGH-severity (error) tamper
 *    event; re-baseline after reporting suppresses a repeat alert
 *  - upgrade-in-progress suppression: a runtime change WHILE a self-upgrade is
 *    in progress RE-BASELINES SILENTLY instead of alerting (the false-positive
 *    the upgrade handshake exists to prevent), and rebaseline() commits it
 *  - config-tamper: an enable* flag flipped true→false (monitoring disabled
 *    locally) is level "error"; a benign edit is "warn"; re-baseline after
 *    reporting fires it once
 *  - liveness: a present clean-exit marker is quiet (and consumed); a missing
 *    one on a non-first run reports an unclean shutdown (catches kill -9); a
 *    genuine first run is quiet
 *  - stop-signal recording: managed / during-upgrade = info, unexpected = warn
 *  - a throwing collector never propagates out of check()
 *  - bounded state (one baseline entry per runtime file)
 *
 * Same standalone style as tests/agent-netmon.test.ts.
 */

import { createRequire } from "module";
import { createHash } from "crypto";

const requireCjs = createRequire(import.meta.url);
const {
  createSelfProtect,
  extractEnableFlags,
  disabledFlags,
  flagDiff,
} = requireCjs("../agent/exsiem-selfprotect.js");

// ── Test framework ────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else       { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const sha256 = (s: string) => createHash("sha256").update(Buffer.from(s)).digest("hex");

// ── In-memory harness ─────────────────────────────────────────────────────────
const INSTALL = "/opt/exsiem";
const BASELINE = "/state/agent-selfprotect-baseline.json";
const CLEAN = "/state/agent-selfprotect-clean.marker";
const CONFIG = "/state/agent-config.json";
const RUNTIME = ["exsiem-agent.js", "exsiem-selfupdate.js", "exsiem-selfprotect.js", "sca-policies/linux-baseline.json"];

interface Harness {
  sp: any;
  store: Record<string, string>;
  warnings: string[];
  join: (rel: string) => string;
}
function makeHarness(opts: {
  files?: Record<string, string>;
  upgrade?: () => boolean;
  managed?: () => boolean;
  now?: () => number;
  hashFile?: (p: string) => string;
  runtimeFiles?: string[];
  installDir?: string;
} = {}): Harness {
  const store: Record<string, string> = { ...(opts.files || {}) };
  const warnings: string[] = [];
  const join = (rel: string) => `${INSTALL}/${rel}`;
  // The module joins installDir and each runtime file with path.join, which
  // on the Windows lane spells the result with backslashes; the store is
  // keyed with forward slashes, so every injected call normalises its path.
  const key = (p: string) => p.replace(/\\/g, "/");
  const sp = createSelfProtect({
    installDir: opts.installDir || INSTALL,
    runtimeFiles: opts.runtimeFiles || RUNTIME,
    baselinePath: BASELINE,
    cleanMarkerPath: CLEAN,
    configPath: CONFIG,
    now: opts.now,
    isUpgradeInProgress: opts.upgrade,
    serviceManaged: opts.managed,
    log: (m: string) => warnings.push(m),
    hashFile: opts.hashFile ? ((p: string) => opts.hashFile!(key(p))) : ((p: string) => { const k = key(p); if (k in store) return sha256(store[k]); throw new Error(`ENOENT ${p}`); }),
    readFile: (p: string) => { const k = key(p); if (k in store) return store[k]; throw new Error(`ENOENT ${p}`); },
    writeFile: (p: string, c: string) => { store[key(p)] = c; },
    existsSync: (p: string) => key(p) in store,
    rm: (p: string) => { delete store[key(p)]; },
    statSync: (p: string) => { const k = key(p); if (k in store) return { size: store[k].length }; throw new Error(`ENOENT ${p}`); },
    readdir: () => [],
  });
  return { sp, store, warnings, join };
}

// A store pre-populated with all runtime files + a config.
function seedFiles(configObj: any = { url: "x", apiKey: "y", enableFim: true, enableThreatScan: true }): Record<string, string> {
  const files: Record<string, string> = {};
  for (const rel of RUNTIME) files[`${INSTALL}/${rel}`] = `// content of ${rel}\n`;
  files[CONFIG] = JSON.stringify(configObj);
  return files;
}
const tamperEvents = (r: any, event: string) => r.events.filter((e: any) => e.metadata && e.metadata.event === event);

// ── Section 1: pure helpers ───────────────────────────────────────────────────
function testPureHelpers() {
  section("Pure helpers: enable-flag extraction + diff");

  assertEq(
    extractEnableFlags(JSON.stringify({ url: "u", apiKey: "k", enableFim: true, enableThreatScan: false, intervalSecs: 30 })),
    { enableFim: true, enableThreatScan: false },
    "extractEnableFlags picks only boolean enable* keys (no secrets/non-bools)",
  );
  assertEq(extractEnableFlags("{not json"), null, "extractEnableFlags returns null on unparseable config");
  assertEq(extractEnableFlags(JSON.stringify({ enableSelfProtection: "yes" })), {}, "non-boolean enable* is ignored");

  assertEq(
    disabledFlags({ enableFim: true, enableNetworkMonitor: true }, { enableFim: false, enableNetworkMonitor: true }),
    ["enableFim"],
    "disabledFlags flags only true→false transitions",
  );
  assertEq(
    disabledFlags({ enableFim: false }, { enableFim: true }),
    [],
    "false→true is NOT a disable",
  );
  assertEq(
    flagDiff({ enableFim: true, enableSca: false }, { enableFim: false, enableSca: false }),
    { enableFim: { from: true, to: false } },
    "flagDiff reports only the changed flag with from/to",
  );
}

// ── Section 2: runtime integrity ──────────────────────────────────────────────
function testRuntimeIntegrity() {
  section("Runtime integrity: first-run silent, modified/added/removed, re-baseline");

  // The module spells each runtime path with path.join; on the Windows lane
  // that is backslashes, and this harness must still find its files. A
  // backslash-spelled install dir reproduces that on any platform.
  {
    const w = makeHarness({ files: seedFiles(), installDir: "\\opt\\exsiem" });
    w.sp.ensureBaseline();
    assertEq(Object.keys(w.sp._baseline().runtime).length, RUNTIME.length,
      "the harness serves the paths the module spells on Windows (backslashes) — every runtime file is hashed");
  }

  const h = makeHarness({ files: seedFiles() });
  h.sp.ensureBaseline();
  assert(BASELINE in h.store, "first run persists a baseline file");
  const first = h.sp.check();
  assertEq(first.events.length, 0, "first check after baseline is SILENT (no tamper events)");
  assertEq(Object.keys(h.sp._baseline().runtime).length, RUNTIME.length, "baseline holds one hash per runtime file (bounded)");

  // Modify a runtime module.
  h.store[h.join("exsiem-agent.js")] = "// content of exsiem-agent.js\n// INJECTED BACKDOOR\n";
  const mod = h.sp.check();
  const modEvents = tamperEvents(mod, "runtime-tamper");
  assertEq(modEvents.length, 1, "a modified runtime file yields exactly one tamper event");
  assertEq(modEvents[0].level, "error", "runtime tamper is HIGH severity (error)");
  assertEq(modEvents[0].source, "agent-selfprotect", "runtime tamper source = agent-selfprotect");
  assertEq(modEvents[0].category, "agent-tamper", "runtime tamper category = agent-tamper");
  assertEq(modEvents[0].metadata.action, "modified", "action = modified");
  assertEq(modEvents[0].metadata.file, "exsiem-agent.js", "file recorded");
  assert(typeof modEvents[0].metadata.previousHash === "string" && typeof modEvents[0].metadata.hash === "string", "before/after hashes present");
  assert(modEvents[0].metadata.previousHash !== modEvents[0].metadata.hash, "before/after hashes differ");

  // Re-baseline after reporting → next cycle is quiet.
  const modAgain = h.sp.check();
  assertEq(tamperEvents(modAgain, "runtime-tamper").length, 0, "re-baseline suppresses a repeat alert for the same change");

  // Add a new runtime file (attacker drops a module the set knows about).
  const h2 = makeHarness({ files: seedFiles() });
  // Baseline WITHOUT one file, then make it appear.
  delete h2.store[h2.join("exsiem-selfupdate.js")];
  h2.sp.ensureBaseline();
  h2.sp.check(); // seed silent
  h2.store[h2.join("exsiem-selfupdate.js")] = "// dropped module\n";
  const added = tamperEvents(h2.sp.check(), "runtime-tamper");
  assertEq(added.length, 1, "an added runtime file is detected");
  assertEq(added[0].metadata.action, "added", "action = added");
  assertEq(added[0].metadata.previousHash, null, "added event has no previousHash");

  // Remove a runtime file.
  const h3 = makeHarness({ files: seedFiles() });
  h3.sp.ensureBaseline();
  h3.sp.check();
  delete h3.store[h3.join("exsiem-selfprotect.js")];
  const removed = tamperEvents(h3.sp.check(), "runtime-tamper");
  assertEq(removed.length, 1, "a removed runtime file is detected");
  assertEq(removed[0].metadata.action, "removed", "action = removed");
  assertEq(removed[0].metadata.hash, null, "removed event has no current hash");
}

// ── Section 3: upgrade-in-progress suppression ────────────────────────────────
function testUpgradeSuppression() {
  section("Upgrade handshake: a change during a confirmed upgrade re-baselines silently");

  let upgrading = false;
  const h = makeHarness({ files: seedFiles(), upgrade: () => upgrading });
  h.sp.ensureBaseline();
  h.sp.check();

  // Simulate the self-upgrade rewriting a module WHILE the marker is present.
  upgrading = true;
  h.store[h.join("exsiem-agent.js")] = "// content of exsiem-agent.js\n// v2 legitimately upgraded\n";
  const during = h.sp.check();
  assertEq(during.suppressed, true, "check() reports suppressed while an upgrade is in progress");
  assertEq(during.events.length, 0, "NO tamper event is raised during an upgrade (the false-positive guard)");
  assertEq(h.sp._baseline().runtime["exsiem-agent.js"], sha256(h.store[h.join("exsiem-agent.js")]), "baseline silently re-hashed the upgraded file");

  // Upgrade completes — the marker clears. The next check sees no change.
  upgrading = false;
  const after = h.sp.check();
  assertEq(tamperEvents(after, "runtime-tamper").length, 0, "no alert after the upgrade completes (baseline already tracks new files)");

  // Explicit rebaseline() (confirmUpgrade / rollback handshake) also commits.
  h.store[h.join("exsiem-selfupdate.js")] = "// rolled forward\n";
  const rb = h.sp.rebaseline("upgrade-confirmed");
  assertEq(rb.status, "rebaselined", "rebaseline() returns a rebaselined status");
  assertEq(tamperEvents(h.sp.check(), "runtime-tamper").length, 0, "post-rebaseline check is silent");
}

// ── Section 4: config tamper ──────────────────────────────────────────────────
function testConfigTamper() {
  section("Config tamper: enable* off = error, benign edit = warn, reported once");

  const h = makeHarness({ files: seedFiles({ url: "u", apiKey: "k", enableFim: true, enableThreatScan: true }) });
  h.sp.ensureBaseline();
  assertEq(tamperEvents(h.sp.check(), "config-tamper").length, 0, "baselined config is silent");

  // Attacker disables FIM locally.
  h.store[CONFIG] = JSON.stringify({ url: "u", apiKey: "k", enableFim: false, enableThreatScan: true });
  const off = tamperEvents(h.sp.check(), "config-tamper");
  assertEq(off.length, 1, "a config change is reported");
  assertEq(off[0].level, "error", "disabling a monitor locally (enableFim true→false) is HIGH severity (error)");
  assertEq(off[0].metadata.disabledFlags, ["enableFim"], "the disabled flag is named");
  assertEq(off[0].metadata.changedFlags, { enableFim: { from: true, to: false } }, "before/after flag diff present");
  assert(off[0].metadata.previousHash !== off[0].metadata.hash, "config before/after hashes differ");

  // Re-baseline after report → same state is quiet next cycle.
  assertEq(tamperEvents(h.sp.check(), "config-tamper").length, 0, "config tamper reported once (re-baselined)");

  // Benign edit (no enable* flip): add a non-security key.
  h.store[CONFIG] = JSON.stringify({ url: "u", apiKey: "k", enableFim: false, enableThreatScan: true, intervalSecs: 45 });
  const benign = tamperEvents(h.sp.check(), "config-tamper");
  assertEq(benign.length, 1, "a benign config edit is still surfaced");
  assertEq(benign[0].level, "warn", "a benign edit (no monitor disabled) is a warn, not error");
  assertEq(benign[0].metadata.disabledFlags, [], "no disabled flags on a benign edit");
}

// ── Section 5: liveness / unclean shutdown ────────────────────────────────────
function testLiveness() {
  section("Liveness: clean marker quiet+consumed, missing = unclean (kill -9), first run quiet");

  // First-ever run: no baseline existed, no clean marker → quiet.
  const first = makeHarness({ files: seedFiles() });
  first.sp.ensureBaseline();
  assertEq(first.sp.checkStartupLiveness(), null, "genuine first run reports no unclean shutdown");

  // Previous run existed and stopped cleanly (marker present) → quiet + consumed.
  const clean = makeHarness({ files: { ...seedFiles(), [BASELINE]: JSON.stringify({ version: 1, runtime: {}, config: {} }), [CLEAN]: JSON.stringify({ ts: "t" }) } });
  clean.sp.ensureBaseline();
  assertEq(clean.sp._baselineExisted(), true, "a pre-existing baseline marks the run as not-first");
  assertEq(clean.sp.checkStartupLiveness(), null, "a present clean-exit marker → no unclean report");
  assert(!(CLEAN in clean.store), "the clean-exit marker is consumed on startup (absent during the live run)");

  // Previous run existed but did NOT record a clean shutdown (kill -9) → report.
  const killed = makeHarness({ files: { ...seedFiles(), [BASELINE]: JSON.stringify({ version: 1, runtime: {}, config: {} }) } });
  killed.sp.ensureBaseline();
  const unclean = killed.sp.checkStartupLiveness();
  assert(unclean !== null, "a missing clean-exit marker on a non-first run reports an unclean shutdown");
  assertEq(unclean.metadata.event, "unclean-shutdown", "unclean-shutdown event shape");
  assertEq(unclean.level, "warn", "unclean shutdown is a warn");
  assertEq(unclean.source, "agent-selfprotect", "unclean shutdown source");

  // markCleanExit writes the marker so the NEXT start is quiet.
  killed.sp.markCleanExit();
  assert(CLEAN in killed.store, "markCleanExit writes the clean-exit marker");
}

// ── Section 6: stop-signal recording ──────────────────────────────────────────
function testStopSignal() {
  section("Stop-signal recording: managed/upgrade = info, unexpected = warn");

  const unexpected = makeHarness({ files: seedFiles(), managed: () => false, upgrade: () => false });
  const ev1 = unexpected.sp.stopSignalEvent("SIGTERM");
  assertEq(ev1.level, "warn", "an unexpected stop (not managed, no upgrade) is suspicious → warn");
  assertEq(ev1.metadata.managed, false, "unexpected stop metadata.managed=false");
  assertEq(ev1.metadata.event, "stop-signal", "stop-signal event shape");
  assertEq(ev1.metadata.signal, "SIGTERM", "signal recorded");

  const managed = makeHarness({ files: seedFiles(), managed: () => true });
  assertEq(managed.sp.stopSignalEvent("SIGTERM").level, "info", "a service-managed stop is expected → info");

  const upg = makeHarness({ files: seedFiles(), managed: () => false, upgrade: () => true });
  const ev3 = upg.sp.stopSignalEvent("SIGINT");
  assertEq(ev3.level, "info", "a stop during an in-progress upgrade restart is expected → info");
  assertEq(ev3.metadata.duringUpgrade, true, "duringUpgrade flag set");
}

// ── Section 7: resilience + bounded state ─────────────────────────────────────
function testResilience() {
  section("Resilience: throwing collectors never propagate; bounded state");

  // hashFile throws for everything → check() must not throw, and must warn.
  const h = makeHarness({ files: seedFiles(), hashFile: () => { throw new Error("boom"); } });
  let threw = false;
  try {
    h.sp.ensureBaseline();
    const r = h.sp.check();
    assert(Array.isArray(r.events), "check() returns an events array even when hashing fails");
  } catch { threw = true; }
  assert(!threw, "a throwing hashFile never propagates out of check()");
  assert(h.warnings.length > 0, "a hashing failure is logged (warn-once)");

  // A garbage baseline file on disk is rebuilt, not fatal.
  const h2 = makeHarness({ files: { ...seedFiles(), [BASELINE]: "{not valid json" } });
  let threw2 = false;
  try { h2.sp.ensureBaseline(); } catch { threw2 = true; }
  assert(!threw2, "a corrupt baseline file is rebuilt, not fatal");
  assertEq(Object.keys(h2.sp._baseline().runtime).length, RUNTIME.length, "rebuilt baseline is well-formed + bounded");

  // Repeated checks don't grow any state beyond the fixed runtime set.
  const h3 = makeHarness({ files: seedFiles() });
  h3.sp.ensureBaseline();
  for (let i = 0; i < 20; i++) h3.sp.check();
  assertEq(Object.keys(h3.sp._baseline().runtime).length, RUNTIME.length, "runtime baseline stays bounded across many cycles");
}

// ── Runner ────────────────────────────────────────────────────────────────────
function main() {
  console.log("Running agent self-protection / anti-tamper tests...\n");
  try {
    testPureHelpers();
    testRuntimeIntegrity();
    testUpgradeSuppression();
    testConfigTamper();
    testLiveness();
    testStopSignal();
    testResilience();
  } catch (err: any) {
    console.error(`\n💥 Test crashed: ${err.message}`);
    console.error(err.stack);
    process.exit(2);
  }
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════════");
  if (failures.length > 0) {
    console.log("\nFailed assertions:");
    failures.forEach((f) => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All agent self-protection tests passed!");
  process.exit(0);
}
main();
