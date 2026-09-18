/**
 * File integrity notices a change in about a second, not in five minutes.
 *
 * FIM was a periodic walk: list every watched file, hash each one, compare,
 * every five minutes by default. That is a five-minute window in which a web
 * shell can be dropped, used and deleted with nothing recorded but a deletion —
 * and on a large tree the walk is the agent's most expensive loop, so
 * shortening the interval is not the answer.
 *
 * agent/exsiem-fimwatch.js watches instead, and the walk STAYS as the
 * reconciliation pass. Proven here with an injected filesystem and injected
 * timers, so no real files and no real time:
 *   1. a recursive watch is preferred, and where the platform has none each
 *      directory is watched individually;
 *   2. changes are debounced per path, so one editor save is one event;
 *   3. the pending set is bounded — an `rm -rf` of a watched tree cannot become
 *      unbounded memory — and what is dropped is what the walk still covers;
 *   4. running out of inotify watches is reported as the configuration problem
 *      it is, and never as a crash;
 *   5. a watched FILE is watched through its directory, because editors replace
 *      files rather than writing them in place;
 *   6. the wiring: the agent hands changes to the SAME per-file processing the
 *      walk uses, the walk is not removed, and the settings are pushable.
 *
 * Run:  npx tsx tests/agent-fim-realtime.test.ts
 */
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { AGENT_CAPABILITIES } from "../shared/agentCapabilities";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const requireCjs = createRequire(import.meta.url);
const { createFimWatch, SKIP_DIRS } = requireCjs("../agent/exsiem-fimwatch.js");

let passed = 0; let failed = 0; const failures: string[] = [];
function ok(cond: any, msg: string): void { if (cond) passed++; else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); } }
function eq(actual: any, expected: any, msg: string): void {
  ok(actual === expected, `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

/** A fake filesystem + controllable clock and timers. */
function harness(opts: {
  tree?: Record<string, string[]>;      // dir → subdirectory names
  files?: string[];                     // paths that are files, not directories
  recursiveSupported?: boolean;
  enospcAfter?: number;
  maxDirs?: number;
  debounceMs?: number;
} = {}) {
  const tree = opts.tree ?? {};
  const files = new Set(opts.files ?? []);
  const changed: string[] = [];
  const logged: string[] = [];
  const handlers = new Map<string, (e: string, f: string) => void>();
  let clock = 0;
  let pendingTimer: { fn: () => void; at: number } | null = null;
  let watchCalls = 0;

  const fsMock = {
    watch(dir: string, o: any, cb: any) {
      watchCalls++;
      if (o?.recursive && opts.recursiveSupported === false) {
        const e: any = new Error("recursive watch not supported"); e.code = "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM"; throw e;
      }
      if (opts.enospcAfter != null && watchCalls > opts.enospcAfter) {
        const e: any = new Error("ENOSPC: no space left"); e.code = "ENOSPC"; throw e;
      }
      handlers.set(dir, cb);
      return { close() { handlers.delete(dir); }, on() { /* error handler */ }, unref() { /* not a real handle */ } };
    },
    statSync(p: string) {
      if (files.has(p)) return { isFile: () => true, isDirectory: () => false };
      if (p in tree || Object.values(tree).some((kids) => kids.includes(p.split("/").pop()!))) {
        return { isFile: () => false, isDirectory: () => true };
      }
      if (p === "/missing") { const e: any = new Error("ENOENT"); e.code = "ENOENT"; throw e; }
      return { isFile: () => false, isDirectory: () => true };
    },
    readdirSync(dir: string) {
      return (tree[dir] ?? []).map((name) => ({ name, isDirectory: () => true }));
    },
  };

  const w = createFimWatch({
    platform: "linux",
    paths: Object.keys(tree).length ? [Object.keys(tree)[0]] : [],
    debounceMs: opts.debounceMs ?? 1000,
    maxDirs: opts.maxDirs,
    fs: fsMock,
    now: () => clock,
    setTimeout: (fn: () => void, ms: number) => { pendingTimer = { fn, at: clock + ms }; return { unref() { /* noop */ } }; },
    clearTimeout: () => { pendingTimer = null; },
    onChange: (p: string) => changed.push(p),
    log: (m: string) => logged.push(m),
  });

  return {
    w, changed, logged,
    /** Deliver an OS event for `file` inside `dir`. */
    fire(dir: string, file: string) { handlers.get(dir)?.("change", file); },
    watchedDirs: () => [...handlers.keys()],
    advance(ms: number) {
      clock += ms;
      if (pendingTimer && clock >= pendingTimer.at) { const t = pendingTimer; pendingTimer = null; t.fn(); }
    },
    hasTimer: () => pendingTimer != null,
  };
}

async function main() {
  section("1. one recursive watch where the platform has it, per-directory where it does not");
  {
    const rec = harness({ tree: { "/etc": ["ssh", "pam.d"] }, recursiveSupported: true });
    eq(rec.w.start(), true, "watching starts");
    eq(rec.w.isRecursive(), true, "a recursive watch covers the tree with one handle");
    eq(rec.watchedDirs().length, 1, "…so exactly one directory is watched");

    const flat = harness({ tree: { "/etc": ["ssh", "pam.d"], "/etc/ssh": [], "/etc/pam.d": [] }, recursiveSupported: false });
    eq(flat.w.start(), true, "…and where recursion is unavailable, watching still starts");
    eq(flat.w.isRecursive(), false, "…without claiming to be recursive");
    ok(flat.watchedDirs().length >= 3, `…watching each directory instead (${flat.watchedDirs().length})`);
    ok(flat.watchedDirs().includes("/etc/ssh"), "…including the subdirectories");

    const noisy = harness({ tree: { "/srv": ["app", ".git", "node_modules"], "/srv/app": [], "/srv/.git": [], "/srv/node_modules": [] }, recursiveSupported: false });
    noisy.w.start();
    ok(!noisy.watchedDirs().some((d) => /\.git|node_modules/.test(d)),
      "churn directories are skipped — they burn the kernel's watch budget and produce nothing anyone reads");
    ok(SKIP_DIRS.has(".git") && SKIP_DIRS.has("node_modules"), "…and the skip list says which");
  }

  section("2. changes are debounced per path");
  {
    const h = harness({ tree: { "/etc": [] }, recursiveSupported: true, debounceMs: 1000 });
    h.w.start();
    h.fire("/etc", "shadow");
    h.fire("/etc", "shadow");
    h.fire("/etc", "shadow");
    eq(h.changed.length, 0, "nothing is delivered while the path is still settling");
    eq(h.w.pendingCount(), 1, "…and three events for one file are one pending path");
    h.advance(1000);
    eq(h.changed.length, 1, "one settled change is delivered once");
    eq(h.changed[0], "/etc/shadow", "…as the full path");

    h.fire("/etc", "passwd");
    h.advance(1000);
    eq(h.changed.length, 2, "a later change to another file is its own event");
    eq(h.w.stats().delivered, 2, "…and both are counted");
  }

  section("3. the pending set is bounded, and the walk is what covers the overflow");
  {
    const h = harness({ tree: { "/data": [] }, recursiveSupported: true });
    h.w.start();
    for (let i = 0; i < 6000; i++) h.fire("/data", `f${i}`);
    ok(h.w.pendingCount() <= 5000, `an rm -rf of a watched tree cannot become unbounded memory (${h.w.pendingCount()} pending)`);
    ok(h.w.stats().dropped > 0, "…and the overflow is counted rather than hidden");
  }

  section("4. running out of inotify watches is a configuration problem, not a crash");
  {
    const h = harness({
      tree: { "/big": ["a", "b", "c"], "/big/a": [], "/big/b": [], "/big/c": [] },
      recursiveSupported: false, enospcAfter: 2,
    });
    let threw = false;
    try { h.w.start(); } catch { threw = true; }
    ok(!threw, "ENOSPC never escapes start()");
    ok(h.logged.some((m) => /out of inotify watches/.test(m)), "…it is reported");
    ok(h.logged.some((m) => /max_user_watches/.test(m) && /the periodic walk still covers everything/.test(m)),
      "…naming the kernel setting and saying coverage is not lost");
    eq(h.w.isTruncated(), true, "…and the watcher admits it is partial");

    const capped = harness({
      tree: { "/big": ["a", "b", "c", "d"], "/big/a": [], "/big/b": [], "/big/c": [], "/big/d": [] },
      recursiveSupported: false, maxDirs: 2,
    });
    capped.w.start();
    ok(capped.watchedDirs().length <= 2, "the directory cap is enforced");
    eq(capped.w.isTruncated(), true, "…and a tree bigger than the cap says so rather than silently covering a subset");
    ok(capped.logged.some((m) => /configured maximum/.test(m)), "…out loud");
  }

  section("5. a watched FILE is watched through its directory");
  {
    const h = harness({ tree: {}, files: ["/etc/shadow"], recursiveSupported: true });
    eq(h.w.start(["/etc/shadow"]), true, "a file path is accepted");
    ok(h.watchedDirs().includes("/etc"), "…by watching its directory, because an editor replaces a file rather than writing it in place");
    const missing = harness({ tree: {}, recursiveSupported: true });
    eq(missing.w.start(["/missing"]), false, "a path that does not exist yet is not watched");
    ok(missing.logged.some((m) => /the periodic walk picks it up when it appears/.test(m)), "…and says the walk will find it");
    const stopped = harness({ tree: { "/etc": [] }, recursiveSupported: true });
    stopped.w.start();
    stopped.w.stop();
    eq(stopped.watchedDirs().length, 0, "stop() releases every watch");
    eq(stopped.w.isActive(), false, "…and the watcher reports itself inactive");
  }

  section("6. wiring: the same per-file processing, the walk kept, the settings pushable");
  {
    const agent = readFileSync(join(ROOT, "agent/exsiem-agent.js"), "utf8");
    ok(/const \{ createFimWatch \} = require\("\.\/exsiem-fimwatch"\);/.test(agent), "the agent requires the module");
    const sync = agent.slice(agent.indexOf("function syncFimWatch()"), agent.indexOf("function syncFimWatch()") + 2000);
    ok(/processFimFile\(changedPath, st, false\)/.test(sync),
      "a realtime change goes through the SAME per-file processing the walk uses — one baseline, one event shape");
    ok(/saveFimBaseline\(\)/.test(sync), "…and the baseline is persisted, so the next walk does not re-report it");
    ok(/enableFimRealtime: getBool\("ENABLE_FIM_REALTIME", "enableFimRealtime", true\)/.test(agent), "it is on by default");
    ok(/async function scanFim\(/.test(agent) && /setManagedInterval\("fim"/.test(agent),
      "the periodic walk is still there — realtime is an addition, not a replacement, because only the walk reconciles deletions");
    ok(/syncFimWatch\(\);/.test(agent), "watching is established at boot");

    const remote = agent.slice(agent.indexOf("const REMOTE_CONFIG_KEYS = ["), agent.indexOf("const SECURITY_ENABLE_KEYS"));
    for (const k of ["enableFimRealtime", "fimDebounceMs", "fimMaxWatchedDirs"]) {
      ok(new RegExp(`"${k}"`).test(remote), `remotely pushable: ${k}`);
    }
    ok(/\["enableFim", "enableFimRealtime", "fimPaths", "fimDebounceMs", "fimMaxWatchedDirs"\]/.test(agent),
      "a changed path list re-establishes the watches, and turning FIM off takes realtime with it");

    const { RUNTIME_JS } = await import("../server/agentInstaller");
    ok(RUNTIME_JS.includes("exsiem-fimwatch.js"), "the installers ship it");
    ok(/"exsiem-fimwatch\.js",/.test(agent), "self-protection covers it");
    const cap = AGENT_CAPABILITIES.find((c) => c.id === "fimrealtime");
    ok(!!cap && cap.configKey === "enableFimRealtime", "the capability catalog describes it");

    const schema = readFileSync(join(ROOT, "shared/schema.ts"), "utf8");
    const update = schema.slice(schema.indexOf("export const updateAgentConfigSchema"), schema.indexOf("export const updateAgentConfigSchema") + 9000);
    ok(/^\s*enableFimRealtime:/m.test(update), "the strict update schema accepts the toggle");
    const conf = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
    ok(/ENABLE_FIM_REALTIME/.test(conf) && /FIM_DEBOUNCE_MS/.test(conf), "the reference documents the settings");
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    ok(/[Rr]ealtime file integrity/.test(readme), "README describes it");
    const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
    ok(/npx tsx tests\/agent-fim-realtime\.test\.ts/.test(ci), "CI runs this gate");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Realtime file integrity: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ a change is seen when it happens, and the walk still reconciles");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
