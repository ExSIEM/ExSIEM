/**
 * The agent shipping manifest must equal the agent's real dependency closure.
 *
 * WHAT WENT WRONG. `RUNTIME_JS` in server/agentInstaller.ts is the list of files
 * every generated installer copies onto an endpoint. It was hand-maintained, and
 * it was missing three modules — exsiem-aiclient.js, exsiem-multiline.js,
 * exsiem-otlp.js — that exsiem-agent.js requires at TOP LEVEL. Node resolves
 * those requires before any of the agent's own error handling exists, so the
 * agent did not start in degraded mode: it exited with MODULE_NOT_FOUND and
 * never registered. Every installer format was affected, on every fresh install.
 *
 * WHY CI DID NOT CATCH IT. tests/agent-installer.test.ts asserts that each
 * generated artifact contains every entry in RUNTIME_JS. That is a self-
 * consistency check: it compares the manifest against itself, so it is green by
 * construction no matter how much the manifest omits. A test whose oracle is the
 * thing under test cannot fail in the direction that matters.
 *
 * WHAT THIS DOES INSTEAD. It reads agent/exsiem-agent.js, walks every local
 * require()/import() transitively, and asserts the resulting closure is EXACTLY
 * the manifest — both directions:
 *
 *   • Required but not shipped  → the agent cannot start. Release-blocking.
 *   • Shipped but not required  → dead weight on every endpoint, and usually a
 *     sign a collector was removed without being unshipped.
 *
 * The oracle is the source, not a list a human keeps in sync.
 *
 * Run:
 *   npx tsx tests/agent-runtime-closure.test.ts
 */
import { readFileSync, existsSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { RUNTIME_JS } from "../server/agentInstaller";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const AGENT_DIR = join(here, "..", "agent");
const ENTRY = "exsiem-agent.js";

/**
 * Local module references only. A bare specifier ("fs", "node:crypto") is a
 * runtime built-in or an npm dependency and is not ours to ship; anything
 * starting "./" is a file that must be on the endpoint.
 *
 * Deliberately matches require(), static import-from and dynamic import(): a
 * lazily-imported collector is still a file the endpoint needs the moment that
 * code path runs, and shipping it only when the require happens to be top-level
 * would leave a failure that appears days later under a specific config.
 */
function localRefs(src: string): string[] {
  const out = new Set<string>();
  for (const re of [
    /require\(\s*['"](\.\/[^'"]+)['"]\s*\)/g,
    /from\s+['"](\.\/[^'"]+)['"]/g,
    /import\(\s*['"](\.\/[^'"]+)['"]\s*\)/g,
  ]) {
    for (const m of src.matchAll(re)) out.add(m[1]);
  }
  return [...out];
}

const normalise = (ref: string): string => {
  const bare = ref.slice(2);
  return bare.endsWith(".js") ? bare : `${bare}.js`;
};

// ── Walk the closure ────────────────────────────────────────────────────────
const closure = new Set<string>();
const unresolved: string[] = [];
const stack = [ENTRY];
while (stack.length) {
  const file = stack.pop()!;
  if (closure.has(file)) continue;
  closure.add(file);
  const path = join(AGENT_DIR, file);
  if (!existsSync(path)) { unresolved.push(file); continue; }
  for (const ref of localRefs(readFileSync(path, "utf8"))) {
    const next = normalise(ref);
    if (!closure.has(next)) stack.push(next);
  }
}

ok(closure.size > 25, `walked the agent dependency graph from ${ENTRY} and reached ${closure.size} local modules`);
ok(unresolved.length === 0,
  `every module the agent references exists in agent/ — unresolved: ${unresolved.join(", ") || "none"}`);

// ── The manifest must equal the closure ─────────────────────────────────────
const manifest = new Set(RUNTIME_JS);

const requiredNotShipped = [...closure].filter((f) => !manifest.has(f)).sort();
ok(requiredNotShipped.length === 0,
  `every module the agent requires is in RUNTIME_JS — an omission here means every generated installer produces an agent that exits with MODULE_NOT_FOUND before it can register. Missing: ${requiredNotShipped.join(", ") || "none"}`);

const shippedNotRequired = [...manifest].filter((f) => !closure.has(f)).sort();
ok(shippedNotRequired.length === 0,
  `RUNTIME_JS ships nothing the agent does not reference — dead files on every endpoint usually mean a collector was deleted without being unshipped. Extra: ${shippedNotRequired.join(", ") || "none"}`);

// ── Every shipped file actually exists ──────────────────────────────────────
// The installer reads these off disk at generation time. A manifest entry with
// no file behind it fails at download, not at build.
for (const f of RUNTIME_JS) {
  ok(existsSync(join(AGENT_DIR, f)), `manifest entry ${f} exists on disk, so installer generation cannot fail on a missing read`);
}

// ── The three that were missing, named ──────────────────────────────────────
// Pinned individually so a revert is unambiguous in the failure output rather
// than showing up as a set-difference an operator has to interpret.
for (const f of ["exsiem-aiclient.js", "exsiem-multiline.js", "exsiem-otlp.js"]) {
  ok(manifest.has(f),
    `${f} is shipped — it is required unconditionally by exsiem-agent.js, and its absence is what stopped every freshly installed agent from starting`);
}

// ── Guard against the self-consistency trap that hid this ───────────────────
// If a future edit makes this file derive `closure` FROM the manifest, it goes
// back to comparing the manifest with itself. The entry point is the only
// permitted root.
const selfSrc = readFileSync(join(here, "agent-runtime-closure.test.ts"), "utf8");
ok(/const stack = \[ENTRY\];/.test(selfSrc),
  "the closure is rooted at the agent entry point, never seeded from RUNTIME_JS — deriving it from the manifest would recreate the self-consistency check that let this ship");

// A collector present in agent/ but unreachable from the entry point is not a
// failure (it may be loaded by another collector under a config flag), but it is
// worth surfacing: it is either dead code or a missing wire-up.
const onDisk = readdirSync(AGENT_DIR).filter((f) => f.endsWith(".js"));
const orphans = onDisk.filter((f) => !closure.has(f)).sort();
if (orphans.length) {
  console.log(`  [note] ${orphans.length} agent .js file(s) exist but are unreachable from ${ENTRY}: ${orphans.join(", ")}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
