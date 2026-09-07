/**
 * dist/index.js has no top-level import of a devDependency.
 *
 * `npm run build` bundles server/index.ts with esbuild `--packages=external`,
 * so every bare-module import stays an import statement in the output, and
 * Node links all STATIC imports before it executes a line. server/index.ts
 * statically imported ./vite, which statically imports `vite`,
 * `@vitejs/plugin-react` and `vite-plugin-compression2` — devDependencies.
 * The root Dockerfile (the README quick start) installs with
 * `npm ci --production`, so its image died at boot with ERR_MODULE_NOT_FOUND
 * regardless of NODE_ENV. deploy/Dockerfile happened to reinstall the whole
 * dev tree via a stray `npm install drizzle-kit`, which is why the deploy
 * smoke never caught it.
 *
 * This runs the real bundler with the real flags and reads esbuild's metafile:
 * a `dynamic-import` of a devDependency is fine (only evaluated in
 * development); an `import-statement` is the defect.
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import path from "path";
import * as esbuild from "esbuild";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

async function main() {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
  const dev = new Set(Object.keys(pkg.devDependencies ?? {}));
  const prod = new Set(Object.keys(pkg.dependencies ?? {}));

  const entries = ["server/index.ts", "server/syslogWorker.ts"];
  const result = await esbuild.build({
    entryPoints: entries.map((e) => path.join(root, e)),
    bundle: true,
    platform: "node",
    format: "esm",
    packages: "external",
    write: false,
    metafile: true,
    logLevel: "silent",
    outdir: path.join(root, "dist"),
    absWorkingDir: root,
  });

  const bad: string[] = [];
  const dynamicDev: string[] = [];
  for (const [out, meta] of Object.entries(result.metafile!.outputs)) {
    for (const imp of meta.imports) {
      if (!imp.external) continue;
      const name = imp.path.startsWith("@") ? imp.path.split("/").slice(0, 2).join("/") : imp.path.split("/")[0];
      if (name.startsWith("node:") || !dev.has(name) || prod.has(name)) continue;
      if (imp.kind === "import-statement" || imp.kind === "require-call") bad.push(`${out}: ${imp.kind} ${imp.path}`);
      else dynamicDev.push(`${out}: ${imp.kind} ${imp.path}`);
    }
  }
  ok(bad.length === 0, `no output has a static import of a devDependency${bad.length ? ":\n    " + bad.join("\n    ") : ""}`);
  if (bad.length) for (const b of bad) console.log("    " + b);
  void dynamicDev;
  // Belt and braces on the emitted text itself: no `from "vite"` / plugin import.
  const indexOut = result.outputFiles!.find((f) => /index\.js$/.test(f.path))!;
  const text = indexOut.text;
  ok(!/^import [^\n]*from "(vite|@vitejs\/plugin-react|vite-plugin-compression2)";?$/m.test(text),
    "dist/index.js text has no top-level import of vite or its plugins");
  ok(/import\(\s*devServerModule\s*\)/.test(text) || /import\([^)"']*\)/.test(text),
    "the dev server remains reachable through a runtime-resolved dynamic import");

  // And the module that serves production traffic must never grow one back.
  const staticServe = readFileSync(path.join(root, "server/staticServe.ts"), "utf8").replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
  ok(!/from ["'](vite|\.\.\/vite\.config)["']/.test(staticServe), "server/staticServe.ts does not import vite or vite.config");
  const index = readFileSync(path.join(root, "server/index.ts"), "utf8").replace(/\/\/[^\n]*/g, "");
  ok(!/^import [^\n]*from ["']\.\/vite["'];?$/m.test(index), "server/index.ts has no static import of ./vite");
  ok(!/await import\("\.\/vite"\)/.test(index), "…and no LITERAL dynamic import either (esbuild would inline it and hoist vite back to the top)");
  ok(/const devServerModule = "\.\/vite";[\s\S]{0,200}await import\([^)]*devServerModule\)/.test(index),
    "…it loads the dev server through a runtime-resolved specifier");

  console.log(`\n  Production bundle dev imports: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });
