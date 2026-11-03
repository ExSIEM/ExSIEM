/** ExSIEM — release regression test. */
/**
 * A container's dependency layer fails when its install fails, and installs
 * exactly the locked graph — no second, unversioned registry install.
 *
 * 2.1402.0 audit (assessment 110):
 *
 * RG-05 — deploy/Dockerfile ran
 *     npm ci --only=production --ignore-scripts && \
 *     npm install drizzle-kit --save-optional 2>/dev/null || true && \
 *     npm cache clean --force
 * In sh, `a && b || true && c` is `((a && b) || true) && c`: the `|| true`
 * covers `npm ci` too. With npm ci exiting 42 the layer exited 0 — an image
 * could build on a half-installed tree and fail at startup instead.
 *
 * RG-10 — the same line then ran an UNVERSIONED `npm install drizzle-kit`
 * against the live registry, after the locked install: a build-time resolution
 * that mutated the tree npm ci had just produced. drizzle-kit is what
 * tools/db-push.cjs (the migrator entrypoint.sh runs) spawns, so it is now a
 * locked runtime dependency and arrives with `npm ci --omit=dev`.
 *
 * HOW. Every RUN instruction in every Dockerfile in the tree that invokes a
 * package manager is EXECUTED under bash with that package manager stubbed to
 * fail its install verb (exit 42) and every other command stubbed to succeed —
 * the assessor's inert failure-injection, applied to all of them. The layer
 * must exit non-zero. A synthetic copy of the 2.1402.0 line proves the harness
 * reports the defect it was written for.
 *
 * Not exercised: a real `docker build` (no Docker on the assessment hosts).
 *
 * Run: npx tsx tests/docker-dependency-layer-fails-closed.test.ts
 */
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

/** RUN instructions of a Dockerfile, continuation lines joined, comments dropped. */
function runInstructions(src: string): string[] {
  const out: string[] = [];
  const lines = src.split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s*RUN\s/i.test(lines[i])) continue;
    let cmd = lines[i].replace(/^\s*RUN\s+/i, "");
    while (/\\\s*$/.test(cmd) && i + 1 < lines.length) {
      cmd = cmd.replace(/\\\s*$/, " ");
      i++;
      if (/^\s*#/.test(lines[i])) { cmd += "\\"; continue; }   // a comment line inside a continuation
      cmd += lines[i];
    }
    out.push(cmd.trim());
  }
  return out;
}

const PMS: Array<{ bin: string; verbs: RegExp }> = [
  { bin: "npm", verbs: /^(ci|install|i)$/ },
  { bin: "pnpm", verbs: /^(install|i|add)$/ },
  { bin: "pip", verbs: /^install$/ },
  { bin: "pip3", verbs: /^install$/ },
];

/**
 * Run one RUN command with `failing` stubbed to exit 42 on its install verb.
 * Every other command succeeds (command_not_found_handle), so the exit status
 * is decided by the shell's operators alone.
 */
function runLayer(cmd: string, failing: string | null): number {
  const dir = mkdtempSync(join(tmpdir(), "rg-docker-"));
  try {
    for (const pm of PMS) {
      const verbs = pm.verbs.source;
      writeFileSync(join(dir, pm.bin), `#!/bin/bash\nfor a in "$@"; do case "$a" in -*) continue;; esac; if [[ "$a" =~ ${verbs} ]] && [ "${pm.bin}" = "${failing ?? ""}" ]; then exit 42; fi; break; done\nexit 0\n`);
      chmodSync(join(dir, pm.bin), 0o755);
    }
    // python3 -m pip install … is a pip install too.
    writeFileSync(join(dir, "python3"), `#!/bin/bash\nif [ "$1 $2" = "-m pip" ]; then shift 2; exec "${dir}/pip" "$@"; fi\nexit 0\n`);
    chmodSync(join(dir, "python3"), 0o755);
    const script = `command_not_found_handle() { return 0; }\ncd() { return 0; }\n${cmd}\n`;
    const r = spawnSync("/bin/bash", ["-c", script], { env: { PATH: dir }, encoding: "utf8" });
    return r.status ?? 99;
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("\n══ the harness reproduces the 2.1402.0 defect it was written for ══");
{
  const old = "npm ci --only=production --ignore-scripts && npm install drizzle-kit --save-optional 2>/dev/null || true && npm cache clean --force";
  ok(runLayer(old, null) === 0, "the 2.1402.0 deploy/Dockerfile line succeeds when nothing fails (sanity)");
  ok(runLayer(old, "npm") === 0, "…and ALSO exits 0 when `npm ci` fails with 42 — the swallowed failure (RG-05), reproduced");
  ok(runLayer("npm ci --omit=dev --ignore-scripts && npm cache clean --force", "npm") === 42,
    "while a plain `npm ci && npm cache clean` exits 42 on the same injected failure");
}

const dockerfiles = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8" })
  .split("\n").filter((f) => /(^|\/)Dockerfile[^/]*$/.test(f)).sort();

console.log("\n══ RG-05: every package-manager layer in every Dockerfile fails when its install fails ══");
{
  ok(dockerfiles.length >= 4, `found ${dockerfiles.length} Dockerfiles: ${dockerfiles.join(", ")}`);
  let layers = 0;
  for (const f of dockerfiles) {
    for (const run of runInstructions(read(f))) {
      for (const pm of PMS) {
        if (!new RegExp(`(^|[\\s;&|(])(python3 -m )?${pm.bin}\\s`).test(run)) continue;
        if (!new RegExp(`${pm.bin}\\s+(\\S+\\s+)*?(${pm.verbs.source.replace(/^\^/, "").replace(/\$$/, "")})\\b`).test(run)) continue;
        layers++;
        const code = runLayer(run, pm.bin);
        ok(code !== 0, `${f}: \`${run.slice(0, 90)}${run.length > 90 ? "…" : ""}\` exits ${code} when ${pm.bin} fails`);
        ok(runLayer(run, null) === 0, `${f}: …and 0 when it succeeds (the stub harness is not what fails it)`);
      }
    }
  }
  ok(layers >= 6, `${layers} package-manager layer(s) were exercised`);
}

console.log("\n══ RG-10: images install the LOCKED graph — `npm ci` only, never a registry `npm install <pkg>` ══");
{
  for (const f of dockerfiles) {
    for (const run of runInstructions(read(f))) {
      ok(!/\bnpm\s+(install|i|add)\b/.test(run), `${f}: no \`npm install\` in \`${run.slice(0, 70)}\``);
    }
  }
  const deploy = runInstructions(read("deploy/Dockerfile")).find((r) => /npm ci/.test(r) && /omit=dev|only=production|production=true/.test(r));
  ok(!!deploy && /--omit=dev/.test(deploy), "deploy/Dockerfile's production stage installs with `npm ci --omit=dev`");
}

console.log("\n══ RG-10: drizzle-kit, which the shipped migrator runs, is a locked runtime dependency in BOTH lockfiles ══");
{
  const dbPush = read("tools/db-push.cjs");
  ok(/\["drizzle-kit", "push"/.test(dbPush), "tools/db-push.cjs (run by deploy/entrypoint.sh) spawns drizzle-kit — the reason it is a runtime dependency");
  const pkg = JSON.parse(read("package.json"));
  ok(!!pkg.dependencies?.["drizzle-kit"] && !pkg.devDependencies?.["drizzle-kit"], "package.json lists drizzle-kit under dependencies, not devDependencies");
  const lock = JSON.parse(read("package-lock.json"));
  const P: Record<string, any> = lock.packages;
  ok(!!P[""]?.dependencies?.["drizzle-kit"] && !P[""]?.devDependencies?.["drizzle-kit"], "package-lock.json's root agrees");
  // The locked closure must be installable by --omit=dev: nothing in it flagged dev.
  const closure = new Set<string>();
  const resolve = (from: string, name: string): string | null => {
    for (let base = from; ; base = base.replace(/\/?node_modules\/(@[^/]+\/)?[^/]+$/, "")) {
      const k = `${base ? base + "/" : ""}node_modules/${name}`;
      if (P[k]) return k;
      if (!base) return null;
    }
  };
  const walk = (k: string) => {
    if (closure.has(k)) return;
    closure.add(k);
    for (const d of Object.keys(P[k]?.dependencies ?? {})) { const r = resolve(k, d); if (r) walk(r); }
  };
  walk("node_modules/drizzle-kit");
  const devInClosure = [...closure].filter((k) => P[k]?.dev === true);
  ok(closure.size >= 4 && devInClosure.length === 0,
    `drizzle-kit's locked closure (${closure.size} packages) has no entry flagged dev, so \`npm ci --omit=dev\` installs all of it${devInClosure.length ? ": " + devInClosure.join(", ") : ""}`);
  const pnpmLock: any = loadYaml(read("pnpm-lock.yaml"));
  const imp = pnpmLock?.importers?.["."];
  ok(!!imp?.dependencies?.["drizzle-kit"] && !imp?.devDependencies?.["drizzle-kit"],
    "pnpm-lock.yaml's importer lists drizzle-kit under dependencies (pnpm install --frozen-lockfile agrees with package.json)");
  ok(imp?.dependencies?.["drizzle-kit"]?.specifier === pkg.dependencies?.["drizzle-kit"],
    "…with the same specifier package.json declares");
}

console.log(`\n  Docker dependency layers: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ Every container dependency layer fails closed and installs exactly the locked graph.");
