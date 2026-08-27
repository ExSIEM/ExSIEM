/**
 * Every file a container stage RUNS must be a file that stage CONTAINS.
 *
 * deploy/Dockerfile's builder stage copied client/, server/, shared/,
 * migrations/, scripts/ and a handful of config files — and then ran
 * `npm run build`. npm runs the package `prebuild` script first, and prebuild is
 * `tools/fetch-world-atlas.cjs`, which was not in the image. The build died with
 * MODULE_NOT_FOUND before Vite or esbuild started.
 *
 * The same stage is what deploy/docker-compose.yml builds for its mandatory
 * `migrate` service, whose command is `node tools/db-push.cjs --force`, and the
 * app service waits on `service_completed_successfully`. So the documented
 * production installation path could not build, and could not migrate if it had.
 * Both references pointed at files that exist in the repository and not in the
 * image — no runtime state, no environment, nothing to reproduce: reading the
 * Dockerfile is the whole proof.
 *
 * Nothing caught it because every existing container check reads the COMPOSE
 * file. tests/deploy-migration-lifecycle.test.ts asserts that compose references
 * tools/db-push.cjs; it cannot see that the stage compose builds does not have
 * it. A reference and a payload are different facts.
 *
 * So this gate compares them. It parses the COPY instructions of each stage in
 * each Dockerfile, then resolves what that stage actually executes — npm
 * lifecycle scripts for a `npm run build`, compose `command:` arrays for a stage
 * a service targets, the entrypoint script — and asserts every local file path
 * among them is covered by one of that stage's COPYs.
 *
 * It also pins the runtime version identity (F-009): the root production stage
 * omitted VERSION, and server/routes/health.ts falls back to a literal "2.0.0"
 * while updateService and aiAgentIdentity fall back to "unknown", so a packaged
 * image reported a version hundreds of releases stale.
 *
 * Usage: npx tsx tests/container-artifact-completeness.test.ts
 */
import { readFileSync, existsSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

interface Stage { name: string; copies: string[]; runs: string[]; cmd: string }

/** Parse a Dockerfile into stages with their COPY sources and RUN/CMD text. */
function parseStages(text: string): Stage[] {
  const out: Stage[] = [];
  // Join line continuations first — a COPY or RUN can span lines with `\`.
  const lines = text.replace(/\\\n\s*/g, " ").split("\n");
  let cur: Stage | null = null;
  for (const raw of lines) {
    const line = raw.trim();
    if (/^#/.test(line) || !line) continue;
    const from = /^FROM\s+\S+(?:\s+AS\s+(\S+))?/i.exec(line);
    if (from) { cur = { name: (from[1] ?? `stage${out.length}`).toLowerCase(), copies: [], runs: [], cmd: "" }; out.push(cur); continue; }
    if (!cur) continue;
    if (/^COPY\s/i.test(line)) {
      const rest = line.replace(/^COPY\s+/i, "");
      // Drop flags (--from=, --chown=). The last token is the destination.
      const toks = rest.split(/\s+/).filter((t) => !t.startsWith("--"));
      // A COPY from another BUILD STAGE contributes paths built inside the image,
      // not repo paths, so it cannot satisfy a repo-file requirement.
      if (/--from=/i.test(rest)) continue;
      cur.copies.push(...toks.slice(0, -1));
      continue;
    }
    if (/^RUN\s/i.test(line)) { cur.runs.push(line.replace(/^RUN\s+/i, "")); continue; }
    if (/^(CMD|ENTRYPOINT)\s/i.test(line)) { cur.cmd += " " + line; continue; }
  }
  return out;
}

/** True when one of the stage's COPY sources brings `path` into the image. */
function stageHas(stage: Stage, path: string): boolean {
  return stage.copies.some((src) => {
    const s = src.replace(/^\.\//, "").replace(/\/$/, "");
    if (s === "." ) return true;                       // COPY . .
    if (s === path) return true;                       // exact file
    if (path.startsWith(s + "/")) return true;         // directory copy
    // A glob such as package*.json
    if (s.includes("*")) {
      const re = new RegExp("^" + s.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$");
      return re.test(path);
    }
    return false;
  });
}

/** Local script files an npm lifecycle chain executes, from package.json. */
function npmBuildScriptFiles(): string[] {
  const pkg = JSON.parse(read("package.json"));
  const out: string[] = [];
  for (const name of ["prebuild", "build", "postbuild"]) {
    const cmd = pkg.scripts?.[name];
    if (typeof cmd !== "string") continue;
    for (const m of cmd.matchAll(/(?:^|\s)((?:tools|scripts|server|client|shared)\/[\w.\-/]+\.(?:cjs|mjs|js|ts))/g)) {
      out.push(m[1]);
    }
  }
  return [...new Set(out)];
}

/** File paths a shell/exec command line refers to, restricted to repo dirs. */
function commandFiles(cmd: string): string[] {
  return [...new Set(
    [...cmd.matchAll(/(?:^|["'\s,\[])((?:tools|scripts|migrations|deploy)\/[\w.\-/]+\.(?:cjs|mjs|js|ts|sh|sql))/g)].map((m) => m[1]),
  )];
}

function main(): void {
  const dockerfiles: Array<[string, Stage[]]> = [
    ["Dockerfile", parseStages(read("Dockerfile"))],
    ["deploy/Dockerfile", parseStages(read("deploy/Dockerfile"))],
  ];

  console.log("\n=== the parser sees real stages, so what follows is a real check ===");
  for (const [name, stages] of dockerfiles) {
    ok(stages.length >= 2, `${name} parses into stages  [${stages.map((s) => s.name).join(", ")}]`);
    ok(stages.some((s) => s.copies.length > 0), `${name} has COPY instructions the check can read`);
  }

  console.log("\n=== a stage that runs `npm run build` contains the scripts npm will run ===");
  {
    const scriptFiles = npmBuildScriptFiles();
    ok(scriptFiles.length > 0,
      `package.json's build chain references local scripts  [${scriptFiles.join(", ")}]`);
    for (const f of scriptFiles) {
      ok(existsSync(join(ROOT, f)), `    ${f} exists in the repo (so an absent one in the image is a packaging bug)`);
    }
    for (const [name, stages] of dockerfiles) {
      for (const stage of stages) {
        if (!stage.runs.some((r) => /npm\s+run\s+build/.test(r))) continue;
        for (const f of scriptFiles) {
          ok(stageHas(stage, f),
            `${name} [${stage.name}] runs \`npm run build\` and contains ${f}`);
        }
      }
    }
  }

  console.log("\n=== a stage a compose service targets contains what that service runs ===");
  {
    const compose = read("deploy/docker-compose.yml");
    // Minimal, deliberate parse: service blocks at two-space indent, and within
    // each the build target and command. A YAML library is not worth the
    // dependency for two keys, and being explicit keeps the failure legible.
    const services = compose.split(/\n  (?=[a-z0-9_-]+:)/i);
    let checked = 0;
    for (const svc of services) {
      const target = /target:\s*(\S+)/.exec(svc)?.[1];
      const dockerfile = /dockerfile:\s*(\S+)/.exec(svc)?.[1];
      const cmd = /command:\s*(\[[^\]]*\]|>[\s\S]*?\n\n|.*)/.exec(svc)?.[1] ?? "";
      if (!target || !dockerfile) continue;
      const stages = dockerfiles.find(([n]) => n === dockerfile)?.[1];
      if (!stages) continue;
      const stage = stages.find((s) => s.name === target.toLowerCase());
      ok(!!stage, `compose targets a stage that exists  [${dockerfile} → ${target}]`);
      if (!stage) continue;
      for (const f of commandFiles(cmd)) {
        checked++;
        ok(stageHas(stage, f),
          `the ${target} stage contains ${f}, which a compose service commands it to run`);
      }
    }
    ok(checked > 0, `at least one compose command was resolved against a stage  [${checked} file(s)]`);
  }

  console.log("\n=== the entrypoint's own dependencies are in the stage that runs it ===");
  {
    const stages = dockerfiles.find(([n]) => n === "deploy/Dockerfile")![1];
    const prod = stages.find((s) => s.name === "production")!;
    ok(!!prod, "deploy/Dockerfile has a production stage");
    const entry = read("deploy/entrypoint.sh");
    // The entrypoint prefers tools/db-push.cjs and falls back to an
    // opportunistic drizzle-kit install whose failure is swallowed at build time,
    // so the preferred path must actually be present or startup silently depends
    // on the fallback.
    for (const f of commandFiles(entry).filter((f) => f.startsWith("tools/"))) {
      ok(stageHas(prod, f), `production contains ${f}, which entrypoint.sh prefers`);
    }
  }

  console.log("\n=== every packaged runtime can name its own version ===");
  {
    // health.ts falls back to a literal "2.0.0" and updateService/aiAgentIdentity
    // to "unknown" when VERSION is absent, so an image without it reports a
    // version unrelated to what it is.
    for (const [name, stages] of dockerfiles) {
      const runtime = stages.filter((s) => /^(production|runtime|final)$/.test(s.name) || s === stages[stages.length - 1]);
      for (const stage of runtime) {
        ok(stageHas(stage, "VERSION"),
          `${name} [${stage.name}] ships VERSION, so /api/health does not report a hard-coded fallback`);
      }
    }
    const health = read("server/routes/health.ts");
    ok(/VERSION/.test(health), "control: health really does read VERSION from disk");
  }

  console.log("\n=== a COPY --from=builder names only paths the build produces ===");
  {
    // The first time deploy/Dockerfile was ever built in CI it failed on
    // `COPY --from=builder /app/client/dist` — a directory no build step
    // creates: vite's outDir is dist/public (see vite.config.ts), which the
    // /app/dist copy already ships and the production server serves. Pin the
    // client bundle's real location so the phantom path cannot return.
    const df = read("deploy/Dockerfile");
    ok(!/^\s*COPY[^\n]*client\/dist/m.test(df),
      "no COPY in deploy/Dockerfile references client/dist — the client bundle lives inside dist/public");
    const vite = read("vite.config.ts");
    ok(/outDir:.*dist\/public/.test(vite),
      "control: vite really does emit the client into dist/public");
  }

  console.log("\n=== a directory COPY never flattens into the workdir ===");
  {
    // Docker COPY of a directory source copies its CONTENTS into the
    // destination. `COPY drizzle.config.ts shared/ migrations/ ... ./` put
    // schema.ts at /app/schema.ts instead of /app/shared/schema.ts, so the
    // entrypoint's drizzle push found no schema and the app container looped
    // forever on first boot — the documented stack's first CI bring-up proved
    // it. Every directory source must land in a same-named destination.
    const df = read("deploy/Dockerfile");
    const offenders: string[] = [];
    for (const line of df.split("\n").map((l) => l.trim())) {
      if (!/^COPY\s/i.test(line)) continue;
      const toks = line.replace(/^COPY\s+/i, "").split(/\s+/).filter((t) => !t.startsWith("--"));
      if (toks.length < 2) continue;
      const dest = toks[toks.length - 1];
      const dirSources = toks.slice(0, -1).filter((t) => t.endsWith("/"));
      if (dirSources.length && (dest === "./" || dest === ".")) offenders.push(line);
    }
    ok(offenders.length === 0,
      `no COPY flattens a directory into the workdir${offenders.length ? " — offending: " + offenders.join(" | ") : ""}`);
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} container-artifact-completeness: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("FAILURES:\n - " + fails.join("\n - "));
    console.log("\nA container that references a file it does not carry fails at run time,");
    console.log("deterministically, on the installation path the README documents.");
  }
  process.exit(failed === 0 ? 0 : 1);
}

main();
