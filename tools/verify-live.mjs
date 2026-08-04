// One-command live verification: run the fast end-to-end checks against a
// running server, in order, and summarize. This is the "does the product
// actually work, right now, on this box" gate — complementary to the unit/gate/
// smoke suites, which prove pieces in isolation without a live server.
//
// Runs (each is self-cleaning, leaves no residue):
//   1. e2e-ingest-to-detection  — ingest → alert → offense (the value path)
//   2. e2e-search-investigation — ingest → search (the investigation path)
//   3. ui-flow-tests            — the reported-broken interactive UI flows
//
// NOT included (opt in separately, ~10 min): ui-browser-sweep visits all 89
// pages in a real browser — run `npm run verify:ui-sweep` for that.
//
// Prereqs: server on :5000 (npm start), an admin login (EXSIEM_UI_EMAIL /
//          EXSIEM_UI_PASSWORD to override), DATABASE_URL for DB-authoritative
//          checks + cleanup.
// Usage:   npm run verify:live   (or: node tools/verify-live.mjs)
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const BASE = process.env.EXSIEM_BASE ?? "http://localhost:5000";

const STEPS = [
  ["ingest → alert → offense", "e2e-ingest-to-detection.mjs"],
  ["ingest → search",          "e2e-search-investigation.mjs"],
  ["interactive UI flows",     "ui-flow-tests.mjs"],
];

function run(script) {
  return new Promise((resolve) => {
    // Load .env into each child the same way the server does. The DB-authoritative
    // checks and the leak-free cleanup both read DATABASE_URL, and neither npm nor
    // node loads .env on its own — without this, `node tools/verify-live.mjs` run
    // directly leaves the children without DATABASE_URL, turning their DB checks
    // into false failures and silently skipping cleanup (leaking the probe rows).
    const child = spawn(process.execPath, ["--env-file-if-exists=.env", join(HERE, script)], {
      stdio: ["ignore", "inherit", "inherit"],
      env: process.env,
    });
    child.on("close", (code) => resolve(code === 0));
    child.on("error", () => resolve(false));
  });
}

// Fail fast with a clear message if the server isn't up, rather than letting
// each child fail its own login with a confusing auth error.
try {
  const r = await fetch(`${BASE}/api/health`, { signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`health ${r.status}`);
} catch (e) {
  console.error(`✗ Server not reachable at ${BASE} (${e?.message ?? e}). Start it with \`npm start\` first.`);
  process.exit(2);
}

const results = [];
for (const [label, script] of STEPS) {
  console.log(`\n───────────────────────────────────────────────\n▶ ${label}  (tools/${script})\n───────────────────────────────────────────────`);
  results.push([label, await run(script)]);
}

console.log("\n═══════════════════════════════════════════════");
console.log("  Live verification summary");
console.log("═══════════════════════════════════════════════");
for (const [label, passed] of results) console.log(`  ${passed ? "✅" : "❌"} ${label}`);
const allGreen = results.every(([, p]) => p);
console.log(allGreen ? "\n✅ All live checks passed." : "\n❌ Some live checks failed (see output above).");
process.exit(allGreen ? 0 : 1);
