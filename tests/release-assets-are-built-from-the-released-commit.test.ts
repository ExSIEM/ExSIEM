/** ExSIEM — release regression test. */
/**
 * Release assets are built from the commit the release tags, and the reusable
 * MSI workflow is actually handed its signing secrets.
 *
 * 2.1402.0 audit (assessment 110):
 *
 * RG-01 — release.yml called agent-msi.yml with `release_tag` and nothing else.
 * A reusable workflow receives NO secret its caller does not pass (explicitly or
 * with `secrets: inherit`), and agent-msi.yml declared none, so on the automatic
 * path `secrets.MSI_SIGNING_PFX_BASE64` was always empty and the signing guard
 * refused every release (closed — never an unsigned MSI — but never an MSI).
 *
 * RG-02 — release.yml proves and tags commit A (`workflow_run.head_sha`) but
 * passed only the tag to the asset workflows, whose checkouts had no `ref`. A
 * reusable workflow runs in its CALLER's context, and on workflow_run the
 * caller's github.sha is main's CURRENT head: CI finishing for A after main
 * moved on to B built the assets from B and uploaded them under A's tag. The
 * attach jobs proved the destination release legitimate, never that the
 * artifact came from it.
 *
 * Both halves are checked as source contracts AND by executing the actual
 * attach-job provenance script (extracted from the workflow) against a stub
 * `gh` in which the tag points at A while the build recorded B.
 *
 * Cannot be proved here: a real GitHub Actions run, secret delivery, Windows
 * signing. This is the source-level contract plus the shell logic.
 *
 * Run: npx tsx tests/release-assets-are-built-from-the-released-commit.test.ts
 */
import { load as loadYaml } from "js-yaml";
import { mkdtempSync, readFileSync, readdirSync, writeFileSync, chmodSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WF_DIR = join(ROOT, ".github", "workflows");
const read = (f: string) => readFileSync(join(WF_DIR, f), "utf8");
const parse = (src: string): any => loadYaml(src);
const onOf = (doc: any) => doc?.on ?? doc?.[true as any] ?? {};

// ── RG-01: the reusable-workflow secret contract ─────────────────────────────
/** Secrets a workflow's jobs read, other than the automatic GITHUB_TOKEN. */
function secretsRead(src: string): Set<string> {
  const doc = parse(src);
  const jobsText = JSON.stringify(doc?.jobs ?? {});
  const out = new Set<string>();
  for (const m of jobsText.matchAll(/secrets\.([A-Za-z_][A-Za-z0-9_]*)/g)) {
    if (m[1] !== "GITHUB_TOKEN") out.add(m[1]);
  }
  return out;
}
/**
 * Every problem with the caller/callee secret contract across a set of
 * workflows. Pure, so the synthetic self-check runs the identical code.
 */
function secretContractProblems(files: Map<string, string>): string[] {
  const problems: string[] = [];
  for (const [file, src] of files) {
    const doc = parse(src);
    for (const [jobName, job] of Object.entries((doc?.jobs ?? {}) as Record<string, any>)) {
      const uses = String(job?.uses ?? "");
      const m = /^\.\/\.github\/workflows\/(.+\.ya?ml)$/.exec(uses);
      if (!m) continue;
      const callee = files.get(m[1]);
      if (!callee) { problems.push(`${file}:${jobName} calls ${m[1]}, which does not exist`); continue; }
      const calleeOn = onOf(parse(callee));
      const declared = new Set(Object.keys(calleeOn?.workflow_call?.secrets ?? {}));
      const needed = secretsRead(callee);
      for (const s of needed) {
        if (!declared.has(s)) problems.push(`${m[1]} reads secrets.${s} but does not declare it under on.workflow_call.secrets`);
      }
      if (job?.secrets === "inherit") continue;
      const passedMap = (job?.secrets ?? {}) as Record<string, string>;
      for (const s of needed) {
        if (!(s in passedMap)) problems.push(`${file}:${jobName} calls ${m[1]}, which reads secrets.${s}, without passing it (no secrets map entry, no 'secrets: inherit')`);
      }
    }
  }
  return problems;
}

const wfFiles = new Map<string, string>(
  readdirSync(WF_DIR).filter((f) => /\.ya?ml$/.test(f)).map((f) => [f, read(f)]),
);

console.log("\n══ RG-01: the contract checker sees the defect it was written for ══");
{
  const callee = `
name: Callee
on:
  workflow_call:
    inputs:
      release_tag: { required: true, type: string }
jobs:
  build:
    runs-on: windows-latest
    steps:
      - run: echo sign
        env:
          PFX_B64: \${{ secrets.MSI_SIGNING_PFX_BASE64 }}
`;
  const caller = `
name: Caller
on: [push]
jobs:
  attach:
    uses: ./.github/workflows/callee.yml
    with:
      release_tag: v1.2.3
`;
  const bad = secretContractProblems(new Map([["callee.yml", callee], ["caller.yml", caller]]));
  ok(bad.some((p) => /does not declare it/.test(p)), "an undeclared callee secret is reported");
  ok(bad.some((p) => /without passing it/.test(p)), "…and a caller that forwards nothing is reported (the 2.1402.0 release.yml shape)");
  const fixedCallee = callee.replace("release_tag: { required: true, type: string }",
    "release_tag: { required: true, type: string }\n    secrets:\n      MSI_SIGNING_PFX_BASE64: { required: false }");
  const inherit = caller.replace("    with:", "    secrets: inherit\n    with:");
  ok(secretContractProblems(new Map([["callee.yml", fixedCallee], ["caller.yml", inherit]])).length === 0,
    "…while a declared secret passed with `secrets: inherit` is accepted");
}

console.log("\n══ RG-01: every reusable workflow call in this repository is handed the secrets it reads ══");
{
  const problems = secretContractProblems(wfFiles);
  ok(problems.length === 0, `no caller/callee secret gaps${problems.length ? ":\n       - " + problems.join("\n       - ") : ""}`);
  const msiOn = onOf(parse(read("agent-msi.yml")));
  for (const s of ["MSI_SIGNING_PFX_BASE64", "MSI_SIGNING_PFX_PASSWORD"]) {
    ok(s in (msiOn?.workflow_call?.secrets ?? {}), `agent-msi.yml declares ${s} for workflow_call`);
    ok(msiOn?.workflow_call?.secrets?.[s]?.required !== true,
      `…as optional, so a missing certificate reaches the signing guard's explanation instead of a call-site error`);
  }
  const rel = parse(read("release.yml"));
  const msiCall = rel?.jobs?.["attach-agent-msi"];
  ok(msiCall?.secrets !== "inherit" && typeof msiCall?.secrets === "object",
    "release.yml forwards the MSI secrets by name (least privilege), not `secrets: inherit`");
  ok(/secrets\.MSI_SIGNING_PFX_BASE64/.test(String(msiCall?.secrets?.MSI_SIGNING_PFX_BASE64 ?? "")) &&
     /secrets\.MSI_SIGNING_PFX_PASSWORD/.test(String(msiCall?.secrets?.MSI_SIGNING_PFX_PASSWORD ?? "")),
    "…each mapped from the same-named repository secret");
  // The fail-closed half must survive: a release run with no PFX still throws.
  const msiSrc = read("agent-msi.yml");
  ok(/if \(\$env:FOR_RELEASE -eq 'true'\) \{\s*throw/.test(msiSrc),
    "agent-msi.yml still refuses to build a release MSI without signing material (fail closed, never unsigned)");
}

// ── RG-02: assets bound to the released commit ───────────────────────────────
console.log("\n══ RG-02: release.yml hands every asset workflow the immutable commit ══");
const relDoc = parse(read("release.yml"));
{
  ok(/steps\.gate\.outputs\.release_sha/.test(String(relDoc?.jobs?.release?.outputs?.sha ?? "")),
    "the release job exports the commit to build as an output (`sha`)");
  const gate = (relDoc?.jobs?.release?.steps ?? []).find((s: any) => s.id === "gate");
  ok(/release_sha=\$CANDIDATE_SHA/.test(String(gate?.run ?? "")) && /CANDIDATE_SHA:\s*\$\{\{\s*steps\.sha\.outputs\.sha/.test(JSON.stringify(gate?.env ?? {}) + "\n" + `CANDIDATE_SHA: ${gate?.env?.CANDIDATE_SHA}`),
    "…which, for a fresh release, is the candidate the job proved and tagged (steps.sha)");
  for (const job of ["attach-agent-msi", "attach-agent-addons"]) {
    const j = relDoc?.jobs?.[job];
    ok(/needs\.release\.outputs\.sha/.test(String(j?.with?.release_sha ?? "")),
      `${job} passes release_sha: needs.release.outputs.sha`);
  }
}

for (const file of ["agent-msi.yml", "agent-addons.yml"]) {
  console.log(`\n══ RG-02: ${file} builds that commit and refuses anything else ══`);
  const src = read(file);
  const doc = parse(src);
  const on = onOf(doc);
  ok(on?.workflow_call?.inputs?.release_sha?.type === "string", `${file} declares a release_sha workflow_call input`);
  for (const [name, job] of Object.entries((doc?.jobs ?? {}) as Record<string, any>)) {
    const checkouts = (job?.steps ?? []).filter((s: any) => /^actions\/checkout@/.test(String(s?.uses ?? "")));
    for (const c of checkouts) {
      ok(/inputs\.release_sha/.test(String(c?.with?.ref ?? "")),
        `${file} job ${name}: checkout pins ref to inputs.release_sha (never the caller's github.sha)`);
    }
  }
  const attach = doc?.jobs?.["attach-to-release"];
  const proof = (attach?.steps ?? []).find((s: any) => /Prove the target release/.test(String(s?.name ?? "")));
  ok(/needs\.[a-z-]+\.outputs\.built_sha/.test(String(proof?.env?.BUILT_SHA ?? "")),
    `${file}: the attach proof receives the built commit from the build job's outputs`);
  ok(/"\$BUILT_SHA" != "\$TAG_SHA"/.test(String(proof?.run ?? "")),
    `${file}: …and refuses when it differs from the commit the tag resolves to`);
  const builder = attach?.needs as string;
  ok(/git rev-parse HEAD/.test(JSON.stringify(doc?.jobs?.[builder]?.steps ?? [])) &&
     /steps\.built\.outputs\.sha/.test(String(doc?.jobs?.[builder]?.outputs?.built_sha ?? "")),
    `${file}: the built commit is read from the checkout itself (git rev-parse HEAD), not restated from an input`);
}
{
  const addons = read("agent-addons.yml");
  ok(!/"generated": \\"\$\{GITHUB_SHA\}\\"/.test(addons) && /"generated\\": \\"\$\{BUILT_SHA\}\\"/.test(addons),
    "addons-manifest.json's `generated` names the built commit, not the caller's GITHUB_SHA");
  ok(/built-sha-\*\.txt/.test(addons) && /refusing to package sidecars built from different commits/.test(addons),
    "package-and-sign refuses a set of sidecars built from different commits");
}

// ── RG-02, executed: the actual attach proof with tag→A, built→B ─────────────
console.log("\n══ RG-02, executed: the attach-job proof script against a stub GitHub ══");
const TAG = "v1.2.3";
const A = "a".repeat(40);
const B = "b".repeat(40);
function stubGh(dir: string, tagSha: string) {
  // Answers exactly the calls the provenance proof makes. Anything else fails
  // loudly, so a change to the proof cannot pass by hitting an unanswered call.
  const script = `#!/usr/bin/env bash
args="$*"
case "$args" in
  "api repos/o/r/git/ref/tags/${TAG}") echo '{"object":{"type":"commit","sha":"${tagSha}"}}' ;;
  "api repos/o/r --jq .default_branch") echo main ;;
  "api repos/o/r/compare/main...${tagSha} --jq .status") echo identical ;;
  api\\ repos/o/r/actions/workflows/*/runs\\?head_sha=${tagSha}\\&status=success\\&event=push\\&per_page=1\\ --jq\\ .total_count) echo 1 ;;
  "api repos/o/r/contents/package.json?ref=${tagSha} -H Accept: application/vnd.github.raw") echo '{"version":"1.2.3"}' ;;
  "api repos/o/r/contents/VERSION?ref=${tagSha} -H Accept: application/vnd.github.raw") echo '1.2.3' ;;
  "release view ${TAG} --repo o/r --json isDraft,body") echo '{"isDraft":false,"body":"notes"}' ;;
  *) echo "stub gh: unexpected call: $args" >&2; exit 97 ;;
esac
`;
  writeFileSync(join(dir, "gh"), script);
  chmodSync(join(dir, "gh"), 0o755);
}
function runProof(file: string, builtSha: string, tagSha: string) {
  const doc = parse(read(file));
  const step = (doc?.jobs?.["attach-to-release"]?.steps ?? []).find((s: any) => /Prove the target release/.test(String(s?.name ?? "")));
  const dir = mkdtempSync(join(tmpdir(), "rg-prov-"));
  try {
    stubGh(dir, tagSha);
    const r = spawnSync("bash", ["-c", String(step?.run ?? "exit 99")], {
      env: { PATH: `${dir}:${process.env.PATH}`, GITHUB_REPOSITORY: "o/r", RELEASE_TAG: TAG, BUILT_SHA: builtSha, GH_TOKEN: "x" },
      encoding: "utf8",
    });
    return { code: r.status, out: `${r.stdout}\n${r.stderr}` };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
for (const file of ["agent-msi.yml", "agent-addons.yml"]) {
  const good = runProof(file, A, A);
  ok(good.code === 0, `${file}: tag→A, built A — the proof passes end to end (exit ${good.code})${good.code ? "\n" + good.out.slice(-600) : ""}`);
  const bad = runProof(file, B, A);
  ok(bad.code !== 0 && /built .*b{40}.* but v1\.2\.3 points at a{40}/.test(bad.out),
    `${file}: tag→A, built B (main moved on) — the proof REFUSES the upload (exit ${bad.code})`);
  const none = runProof(file, "", A);
  ok(none.code !== 0, `${file}: no recorded built commit — refused, not assumed`);
}

console.log(`\n  Release assets bound to the released commit: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ The MSI workflow is handed its signing secrets, and every release asset is built from the commit its tag names.");
