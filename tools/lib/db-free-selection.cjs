/**
 * Which test files can run with no database — worked out, not guessed.
 *
 * `run-tests.cjs --db-free` used to ask one textual question: does the test's
 * own source mention `requireLiveDb` or `DATABASE_URL`? The 2.1406.0 release
 * report ran that selection with no database and 44 of its files failed: each
 * imports a server module that imports `server/db.ts`, which refuses to load
 * without DATABASE_URL. The test never says the word; its imports do.
 *
 * So the selection follows the imports. A test needs a database when it
 * mentions one of the markers, or when its import graph reaches server/db.ts:
 *
 *   - from the test file, and from any helper under tests/ or tools/ it uses:
 *     every import, static or `await import("…")` — a test runs its dynamic
 *     imports (tests/route-inventory-stable reaches the database only through
 *     tools/route-inventory.ts's `await import("../server/routes")`);
 *   - from a product module (server/, shared/, client/): static imports only —
 *     `await import()` inside a function is how the server defers the database
 *     on purpose.
 *
 * Type-only imports are erased before anything loads, so they are not followed.
 * Deliberately conservative the other way: a file wrongly left OUT of the
 * DB-free set still runs in the database lanes; a file wrongly left IN fails.
 */
const fs = require("node:fs");
const path = require("node:path");

const DB_MARKERS = ["requireLiveDb", "DATABASE_URL"];
const EXTS = ["", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs", ".js", "/index.ts", "/index.tsx", "/index.js"];

function stripComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
}

/** Module specifiers a file loads. `dynamicToo` adds `import("…")` calls. */
function specifiersOf(src, dynamicToo) {
  const out = [];
  const code = stripComments(src);
  // import x from "…", import {a} from "…", export … from "…", import "…"
  const stat = /(?:^|[\n;])\s*(import|export)\s+(type\s+)?(?:[^"'`;]*?\sfrom\s*)?["']([^"'\n]+)["']/g;
  for (let m; (m = stat.exec(code)); ) if (!m[2]) out.push(m[3]);
  const req = /\brequire\(\s*["']([^"'\n]+)["']\s*\)/g;
  for (let m; (m = req.exec(code)); ) out.push(m[1]);
  if (dynamicToo) {
    const dyn = /\bimport\(\s*["'`]([^"'`\n$]+)["'`]\s*\)/g;
    for (let m; (m = dyn.exec(code)); ) out.push(m[1]);
  }
  return out;
}

function resolveSpecifier(root, fromFile, spec) {
  let base;
  if (spec.startsWith("./") || spec.startsWith("../")) base = path.resolve(path.dirname(fromFile), spec);
  else if (spec.startsWith("@shared/")) base = path.join(root, "shared", spec.slice(8));
  else if (spec.startsWith("@/")) base = path.join(root, "client", "src", spec.slice(2));
  else return null; // a package: not ours to follow
  for (const ext of EXTS) {
    const p = base + ext;
    try { if (fs.statSync(p).isFile()) return p; } catch { /* next */ }
  }
  // "./x.js" written for a file that is x.ts
  if (/\.[cm]?js$/.test(base)) {
    const p = base.replace(/\.([cm]?)js$/, ".$1ts");
    try { if (fs.statSync(p).isFile()) return p; } catch { /* none */ }
  }
  return null;
}

function makeSelector(root) {
  const dbModule = path.join(root, "server", "db.ts");
  const staticDeps = new Map(); // file -> resolved static imports
  const depsOf = (file) => {
    let d = staticDeps.get(file);
    if (!d) {
      let src = "";
      try { src = fs.readFileSync(file, "utf8"); } catch { /* unreadable: no deps */ }
      const harness = /^(?:tests|tools)[\\/]/.test(path.relative(root, file));
      d = specifiersOf(src, harness).map((s) => resolveSpecifier(root, file, s)).filter(Boolean);
      staticDeps.set(file, d);
    }
    return d;
  };

  /** null when the test needs no database; otherwise why it does. */
  function whyNeedsDatabase(testFile) {
    const src = fs.readFileSync(testFile, "utf8");
    const marker = DB_MARKERS.find((m) => src.includes(m));
    if (marker) return `mentions ${marker}`;
    const first = specifiersOf(src, true).map((s) => resolveSpecifier(root, testFile, s)).filter(Boolean);
    const seen = new Set(), queue = first.map((f) => [f, [f]]);
    while (queue.length) {
      const [file, trail] = queue.shift();
      if (seen.has(file)) continue;
      seen.add(file);
      if (file === dbModule) return `imports ${trail.map((f) => path.relative(root, f)).join(" → ")}`;
      if (!/\.(?:[cm]?ts|tsx|[cm]?js)$/.test(file)) continue;
      for (const dep of depsOf(file)) if (!seen.has(dep)) queue.push([dep, [...trail, dep]]);
    }
    return null;
  }
  return { whyNeedsDatabase };
}

module.exports = { makeSelector, specifiersOf, resolveSpecifier, DB_MARKERS };
