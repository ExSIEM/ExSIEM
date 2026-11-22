/** ExSIEM — release regression test. */
/**
 * Container build inputs are content-locked, and what is not yet locked is a
 * named list that can only shrink.
 *
 * 2.1402.0 audit (assessment 110), RG-11:
 *   * deploy/Dockerfile.ai-service installed exact DIRECT pins from
 *     requirements.txt with no transitive, hash-locked artifact and no
 *     `--require-hashes` — a version is a mutable pointer, a digest is not.
 *   * Dockerfile.art-runner installed three Python packages with no version at
 *     all, resolved against PyPI at build time.
 *   * requirements.txt's header said the GitHub Actions were major-tag pinned;
 *     they have been SHA-pinned for a while (and it opened "SecureWatch", not
 *     ExSIEM).
 *   * Five Dockerfiles take base images by tag, not digest. Those digests could
 *     not be resolved from the remediation host (Docker Hub is not reachable
 *     from it), and a digest written down without being resolved is a guess. So
 *     they are a RATCHET here: the current tag-only FROM lines are listed, a new
 *     one fails, and pinning one fails until it is removed from the list.
 *
 * Run: npx tsx tests/container-build-inputs-are-content-locked.test.ts
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => existsSync(join(ROOT, p)) ? readFileSync(join(ROOT, p), "utf8") : "";

const dockerfiles = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8" })
  .split("\n").filter((f) => /(^|\/)Dockerfile[^/]*$/.test(f)).sort();

/** RUN/COPY/FROM instructions, continuation lines joined. */
function instructions(src: string): Array<{ op: string; arg: string }> {
  const out: Array<{ op: string; arg: string }> = [];
  const lines = src.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*([A-Z]+)\s+(.*)$/.exec(lines[i]);
    if (!m) continue;
    let arg = m[2];
    while (/\\\s*$/.test(arg) && i + 1 < lines.length) {
      arg = arg.replace(/\\\s*$/, " ");
      i++;
      if (/^\s*#/.test(lines[i])) { arg += "\\"; continue; }
      arg += lines[i];
    }
    out.push({ op: m[1], arg: arg.trim() });
  }
  return out;
}

/** Parse a pip requirements lock: name → { version, hashes }. */
function parseLock(src: string) {
  const out = new Map<string, { version: string; hashes: number }>();
  const joined = src.replace(/\\\n/g, " ");
  for (const line of joined.split("\n")) {
    const l = line.replace(/#.*$/, "").trim();
    if (!l || l.startsWith("--index-url")) continue;
    const m = /^([A-Za-z0-9_.\-\[\]]+)==([^\s;]+)/.exec(l);
    out.set(m ? m[1].toLowerCase().replace(/\[.*\]$/, "").replace(/_/g, "-") : `UNPINNED:${l}`, {
      version: m?.[2] ?? "",
      hashes: (l.match(/--hash=sha256:[0-9a-f]{64}/g) ?? []).length,
    });
  }
  return out;
}

console.log("\n══ every pip install in a Dockerfile is hash-locked and transitive ══");
let pipLayers = 0;
for (const f of dockerfiles) {
  const ins = instructions(read(f));
  const copies = ins.filter((i) => i.op === "COPY").map((i) => i.arg);
  for (const { op, arg } of ins) {
    if (op !== "RUN" || !/\bpip3?\s+install\b/.test(arg)) continue;
    pipLayers++;
    ok(/--require-hashes/.test(arg), `${f}: \`${arg.slice(0, 80)}\` uses --require-hashes`);
    ok(/--no-deps/.test(arg), `${f}: …and --no-deps (the lock names every transitive dependency itself)`);
    const lockArg = /-r\s+(\S+)/.exec(arg)?.[1] ?? "";
    ok(/\.lock$/.test(lockArg), `${f}: …installing from a .lock file (${lockArg || "no -r"}), not bare names or requirements.txt`);
    // The lock must be COPYed in from a file that exists in the tree.
    const base = lockArg.split("/").pop()!;
    const src = copies.map((c) => c.split(/\s+/).filter((t) => !t.startsWith("--"))).find((toks) => toks.some((t) => t.endsWith(base)) || toks[toks.length - 1].endsWith(base));
    const srcPath = src?.find((t) => t.endsWith(".lock"));
    ok(!!srcPath && existsSync(join(ROOT, srcPath)), `${f}: …which is COPYed from ${srcPath ?? "<nothing>"} in the tree`);
    if (srcPath && existsSync(join(ROOT, srcPath))) {
      const lock = parseLock(read(srcPath));
      const unpinned = [...lock.keys()].filter((k) => k.startsWith("UNPINNED:"));
      const unhashed = [...lock].filter(([, v]) => v.hashes === 0).map(([k]) => k);
      ok(lock.size >= 3 && unpinned.length === 0 && unhashed.length === 0,
        `${srcPath}: ${lock.size} entries, every one ==-pinned with at least one sha256 hash${unpinned.length + unhashed.length ? ` (bad: ${[...unpinned, ...unhashed].join(", ")})` : ""}`);
      ok(/^# ExSIEM — /.test(read(srcPath)), `${srcPath}: opens with its ExSIEM identity and the command that regenerates it`);
    }
  }
}
ok(pipLayers >= 2, `${pipLayers} pip layer(s) checked (ai-service and art-runner)`);

console.log("\n══ the AI service lock agrees with its declared direct pins ══");
{
  const direct = parseLock(read("deploy/ai-service/requirements.txt").split("\n").filter((l) => !/^\s*#/.test(l)).join("\n"));
  const lock = parseLock(read("deploy/ai-service/requirements.lock"));
  const drift = [...direct].filter(([k, v]) => lock.get(k)?.version !== v.version).map(([k, v]) => `${k}==${v.version} (lock: ${lock.get(k)?.version ?? "absent"})`);
  ok(direct.size >= 10 && drift.length === 0,
    `every one of requirements.txt's ${direct.size} direct pins is in requirements.lock at the same version${drift.length ? ": " + drift.join(", ") : ""} — change a pin, regenerate the lock`);
  const art = parseLock(read("art-runner/requirements.lock"));
  ok(["psycopg2-binary", "pyyaml", "requests"].every((n) => art.has(n) && art.get(n)!.version),
    "art-runner/requirements.lock pins the three packages Dockerfile.art-runner used to install unversioned");
}

console.log("\n══ requirements.txt says what is true ══");
{
  const req = read("deploy/ai-service/requirements.txt");
  ok(/^# ExSIEM — /.test(req), "deploy/ai-service/requirements.txt opens with the ExSIEM identity");
  ok(!/SecureWatch/i.test(req), "…and no longer calls itself 'SecureWatch'");
  ok(!/major-tag[\s#]+pinned/i.test(req), "…and no longer claims the GitHub Actions are major-tag pinned (they are SHA-pinned)");
  const wfs = execFileSync("git", ["ls-files", ".github/workflows"], { cwd: ROOT, encoding: "utf8" }).split("\n").filter(Boolean);
  const tagged = wfs.flatMap((w) => read(w).split("\n").filter((l) => /^\s*-?\s*uses:\s*[^.\s][^@\s]*@(?![0-9a-f]{40}\b)/.test(l)).map((l) => `${w}: ${l.trim()}`));
  ok(tagged.length === 0, `…which is true: no external action in .github/workflows is referenced by tag${tagged.length ? ": " + tagged.slice(0, 3).join("; ") : ""}`);
}

console.log("\n══ base images: digest-pinned, or on the shrinking list of tag-only FROM lines ══");
// The Dockerfile base images still referenced by TAG, as of 2.1402.0. Their
// digests could not be resolved from the remediation host. Pin one
// (`FROM node:22-alpine@sha256:<index digest>`, resolved with
// `docker buildx imagetools inspect node:22-alpine`) and delete its line here.
const TAG_ONLY_BASELINE = new Set([
  "Dockerfile: node:22-alpine AS builder",
  "Dockerfile: node:22-alpine AS production",
  "Dockerfile.art-runner: ubuntu:22.04",
  "deploy/Dockerfile: node:22-alpine AS builder",
  "deploy/Dockerfile: node:22-alpine AS production",
  "deploy/Dockerfile.ai-service: python:3.11-slim AS base",
  "go-processor/Dockerfile: golang:1.27-alpine3.24 AS builder",
  "go-processor/Dockerfile: alpine:3.24",
]);
{
  const stageNames = new Map<string, Set<string>>();
  const tagOnly: string[] = [];
  for (const f of dockerfiles) {
    const stages = new Set<string>();
    for (const { op, arg } of instructions(read(f))) {
      if (op !== "FROM") continue;
      const image = arg.replace(/--platform=\S+\s+/, "").split(/\s+/)[0];
      const as = /\sAS\s+(\S+)/i.exec(arg)?.[1];
      if (!stages.has(image) && !/@sha256:[0-9a-f]{64}$/.test(image)) tagOnly.push(`${f}: ${arg.replace(/--platform=\S+\s+/, "")}`);
      if (as) stages.add(as);
    }
    stageNames.set(f, stages);
  }
  const added = tagOnly.filter((t) => !TAG_ONLY_BASELINE.has(t));
  const stale = [...TAG_ONLY_BASELINE].filter((t) => !tagOnly.includes(t));
  ok(added.length === 0, `no NEW tag-only base image${added.length ? ": " + added.join("; ") + " — pin it by digest" : ""}`);
  ok(stale.length === 0, `the baseline lists nothing that is already pinned or gone${stale.length ? ": " + stale.join("; ") + " — delete it from TAG_ONLY_BASELINE" : ""}`);
  console.log(`     still on tags (${tagOnly.length}): ${tagOnly.join(" | ")}`);
}

console.log(`\n  Container build inputs: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ Python build inputs are hash-locked and transitive; tag-only base images are a shrinking, named list.");
