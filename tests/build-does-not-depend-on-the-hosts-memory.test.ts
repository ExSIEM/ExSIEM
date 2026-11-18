/** ExSIEM — release regression test. */
/**
 * The web build needs a little under 1 GB of JavaScript heap. Node sizes its
 * default heap from the machine's memory, and on a host with the 2 GB the
 * installer names as its minimum that default came to about 910 MB — so
 * `npm run build` died with "Reached heap limit" in the middle of a first
 * install (an ingest node on Rocky Linux 10, 1963 MB). The build script now
 * states its own heap, so the same build succeeds whatever the host has.
 *
 * Ground truth, not a pinned string: the build step is run here with the
 * inherited heap starved to 768 MB — less than the build needs. It can only
 * pass if the script's own setting is what decides.
 */
import { readFileSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const root = join(import.meta.dirname, "..");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const build: string = pkg.scripts.build;
const viteStep = build.split("&&")[0].trim();

console.log("=== 1. the build script states its own heap ===");
ok(/vite/.test(viteStep), `the first build step is the web build (${viteStep})`);
const heap = Number((viteStep.match(/--max-old-space-size=(\d+)/) ?? [])[1] ?? 0);
ok(heap >= 1536, `it sets a heap of at least 1536 MB itself (got ${heap || "none — left to Node's default"})`);
ok(/^node\s/.test(viteStep), "the heap is a flag on the node command line, which an inherited NODE_OPTIONS cannot lower");

console.log("\n=== 2. the installer's minimum is one the build can meet ===");
const minRam = Number((readFileSync(join(root, "install.sh"), "utf8").match(/^MIN_RAM_MB=(\d+)/m) ?? [])[1] ?? 0);
ok(minRam > 0 && minRam <= 2048, `install.sh still accepts a ${minRam} MB host — the case this protects`);

console.log("\n=== 3. the build passes with the inherited heap starved to 768 MB ===");
const out = mkdtempSync(join(tmpdir(), "exsiem-build-heap-"));
try {
  const r = spawnSync("sh", ["-c", `${viteStep} --outDir "${out}" --emptyOutDir`], {
    cwd: root,
    env: { ...process.env, NODE_OPTIONS: "--max-old-space-size=768", PATH: `${join(root, "node_modules/.bin")}:${process.env.PATH}` },
    encoding: "utf8", maxBuffer: 64 * 1024 * 1024, timeout: 15 * 60_000,
  });
  const text = `${r.stdout ?? ""}${r.stderr ?? ""}`;
  ok(!/heap limit|heap out of memory/i.test(text), "the build did not run out of JavaScript heap");
  ok(r.status === 0, `the build exited 0 (got ${r.status})`);
  ok(existsSync(join(out, "index.html")), "…and wrote the web app");
} finally {
  rmSync(out, { recursive: true, force: true });
}

console.log(`\n=== build-does-not-depend-on-the-hosts-memory: ${passed} passed, ${failed} failed ===`);
process.exit(failed ? 1 : 0);
