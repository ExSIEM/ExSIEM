/**
 * Every third-party action a workflow runs is pinned to a commit, not a tag.
 *
 * The jobs that hold release authority — the one that creates the tag and the
 * GitHub Release, the one that keyless-signs the kernel-telemetry add-ons with
 * an OIDC identity, the one that uploads the Windows MSI — ran
 * actions/checkout@v4, actions/download-artifact@v4 and
 * sigstore/cosign-installer@v3 while holding `contents: write` or
 * `id-token: write` (2.1313.0 audit, H-05). A tag is a pointer its publisher
 * can move, and publishers' accounts get taken over: in March 2025 the tags of
 * tj-actions/changed-files were rewritten to a commit that printed the runner's
 * secrets into build logs, and every workflow pinned to a tag ran it in the next
 * build. A workflow pinned to a commit SHA ran what it had reviewed.
 *
 * So: every `uses:` in .github/workflows/*.yml that is not a local reusable
 * workflow (`./…`, which is pinned by being in the same commit) must name
 * `owner/repo@<40-hex commit>`, with the release that commit is in a trailing
 * `# vX.Y.Z` comment — so a reader knows what the hash is, and Dependabot,
 * which keeps a github-actions entry in .github/dependabot.yml for exactly
 * this, bumps hash and comment together. `docker://` references are refused
 * outright: an image tag is as mutable as a git tag and harder to audit.
 *
 * The `uses:` lines are collected two ways — a line scan and a walk of the
 * parsed YAML — and the two must agree, so a spelling the scan does not
 * recognise cannot pass as "not a uses line".
 *
 * Run: npx tsx tests/workflow-actions-sha-pinned.test.ts
 */
import { load as loadYaml } from "js-yaml";
import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WF_DIR = join(ROOT, ".github", "workflows");
const files = readdirSync(WF_DIR).filter((f) => /\.ya?ml$/.test(f)).sort();

// owner/repo[/path]@<40 hex>. A path segment covers actions that live in a
// subdirectory of a monorepo (github/codeql-action/init).
const PINNED = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$/;
const VERSION_COMMENT = /#\s*v\d+(?:\.\d+)*\s*$/;

let total = 0;
console.log(`\n── ${files.length} workflow file(s): every uses: is a commit SHA with its version beside it ──`);
ok(files.length >= 5, `found ${files.length} workflow files (${files.join(", ")})`);

for (const f of files) {
  const src = readFileSync(join(WF_DIR, f), "utf8");

  // 1. Line scan: the reference AND whatever comment follows it on the line.
  const byLine: { line: number; ref: string; comment: string }[] = [];
  src.split("\n").forEach((l, i) => {
    const m = l.match(/^\s*(?:-\s*)?uses:\s*(\S+)\s*(#.*)?$/);
    if (m) byLine.push({ line: i + 1, ref: m[1].replace(/^['"]|['"]$/g, ""), comment: m[2] ?? "" });
  });

  // 2. Parsed YAML: job-level `uses:` (reusable workflows) and step-level.
  const doc: any = loadYaml(src);
  const byYaml: string[] = [];
  for (const job of Object.values<any>(doc?.jobs ?? {})) {
    if (typeof job?.uses === "string") byYaml.push(job.uses);
    for (const step of job?.steps ?? []) if (typeof step?.uses === "string") byYaml.push(step.uses);
  }
  const a = byLine.map((u) => u.ref).sort(), b = [...byYaml].sort();
  ok(JSON.stringify(a) === JSON.stringify(b),
    `${f}: the line scan and the parsed YAML agree on the same ${byYaml.length} uses: reference(s)${a.length !== b.length ? ` — scan ${a.length}, yaml ${b.length}` : ""}`);

  for (const u of byLine) {
    total++;
    if (u.ref.startsWith("./")) { ok(true, `${f}:${u.line} ${u.ref} — local reusable workflow, pinned by being in this commit`); continue; }
    ok(!u.ref.startsWith("docker://"),
      `${f}:${u.line} ${u.ref} — not a docker:// reference (an image tag is mutable and cannot be reviewed as a diff)`);
    ok(PINNED.test(u.ref),
      `${f}:${u.line} ${u.ref} — pinned to a 40-hex commit SHA, not a tag or branch`);
    ok(VERSION_COMMENT.test(u.comment),
      `${f}:${u.line} ${u.ref} — carries a "# vX.Y.Z" comment naming the release the SHA is${u.comment ? ` (got "${u.comment}")` : ""}`);
  }
}
ok(total >= 20, `${total} uses: references were checked — the gate is looking at something`);

console.log("\n── the pins are maintained, not just set ──");
{
  // A pin nobody bumps is a pin to an action that stops receiving fixes. The
  // repository's Dependabot config has to keep a github-actions entry, and
  // Dependabot rewrites the SHA and the version comment together.
  const dependabot: any = loadYaml(readFileSync(join(ROOT, ".github", "dependabot.yml"), "utf8"));
  const gha = (dependabot?.updates ?? []).find((u: any) => u?.["package-ecosystem"] === "github-actions");
  ok(!!gha, ".github/dependabot.yml has a package-ecosystem: github-actions entry");
  ok(gha?.directory === "/", "…for the repository root, where .github/workflows lives");
  ok(["daily", "weekly", "monthly"].includes(String(gha?.schedule?.interval)),
    `…on a schedule (got ${JSON.stringify(gha?.schedule?.interval)})`);
}

console.log("\n── and the TOOLS a workflow installs at run time ──");
{
  // THE SAME ARGUMENT, ONE LAYER DOWN. A `uses:` tag is "a pointer its
  // publisher can move"; `apt-get install -y shellcheck` is a pointer the
  // RUNNER IMAGE moves, on GitHub's schedule rather than this repository's. The
  // failure is worse than an action's, because it lands on whichever commit
  // happens to be pushed after the image rolls: measured over the 35 scripts
  // ci.yml scans, shellcheck 0.9.0 reports nothing and 0.10.0 reports 24
  // SC2319, so the lane would have gone red for every session at once with
  // nothing in the diff to explain it.
  //
  // So a scanner is installed the way gitleaks is: a release pinned by version
  // with its checksum verified, or a package manager given an exact version.
  const SCANNERS = ["shellcheck", "gitleaks", "semgrep", "trivy", "hadolint", "checkov", "grype", "syft"];
  const runText = (f: string): string => {
    // Every `run:` body, taken from the parsed YAML so a spelling the line scan
    // does not recognise cannot hide an install.
    const doc: any = loadYaml(readFileSync(join(WF_DIR, f), "utf8"));
    const out: string[] = [];
    for (const job of Object.values<any>(doc?.jobs ?? {})) {
      for (const step of job?.steps ?? []) if (typeof step?.run === "string") out.push(step.run);
    }
    return out.join("\n");
  };
  let installs = 0;
  for (const f of files) {
    const text = runText(f);
    for (const tool of SCANNERS) {
      // An install, not a mere mention: the tool name next to a package
      // manager, or a release tarball fetched for it.
      const apt = new RegExp(`apt(?:-get)?\\s+install[^\\n]*\\b${tool}\\b`, "i").test(text);
      const pip = new RegExp(`pip3?\\s+install[^\\n]*\\b${tool}\\b`, "i").test(text);
      const rel = new RegExp(`releases/download[^\\n]*${tool}`, "i").test(text);
      if (!apt && !pip && !rel) continue;
      installs++;
      // apt has no pin that survives an image bump: the package VERSION string
      // is the image's, so `=x.y.z-1` breaks on the next image rather than
      // pinning to anything this repository reviewed.
      ok(!apt, `${f}: ${tool} is not installed from apt (an image-managed version is not a pin)`);
      if (pip) {
        ok(new RegExp(`\\b${tool}==\\d+\\.\\d+`, "i").test(text),
          `${f}: ${tool} is pip-installed at an exact version (${tool}==X.Y.Z)`);
      }
      if (rel) {
        const ver = new RegExp(`${tool}_?VERSION=\\d+\\.\\d+`, "i").test(text);
        const sha = new RegExp(`${tool}_?SHA256=[0-9a-f]{64}`, "i").test(text) && /sha256sum\s+-c/.test(text);
        ok(ver, `${f}: ${tool}'s release is pinned by version (a ${tool.toUpperCase()}_VERSION)`);
        ok(sha, `${f}: …and its checksum is declared and VERIFIED (sha256sum -c)`);
      }
    }
  }
  ok(installs >= 2, `${installs} run-time scanner install(s) were checked — the gate is looking at something`);
}

console.log(`\n  Action pinning: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ Every third-party action runs at a reviewed commit, and Dependabot keeps those commits current.");
