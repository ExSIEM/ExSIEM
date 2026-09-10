/**
 * A release must actually carry the files a server downloads from it.
 *
 * `tools/fetch-agent-msi.sh` gets the Windows agent MSI from
 * `releases/download/v<VERSION>/ExSIEMAgent-<AGENT_VERSION>.msi`, and the
 * signed-distribution path gets the kernel-telemetry add-ons the same way. Both
 * producing workflows carried a `release: types: [published]` trigger, which
 * reads as "on a release, attach the assets" and is not what it does.
 *
 * GitHub does not start a workflow run from an event created with the default
 * GITHUB_TOKEN. `release.yml` cuts every release with `gh release create` under
 * `GH_TOKEN: ${{ github.token }}`, so `release: published` never fires for one.
 *
 * MEASURED ON THIS REPOSITORY, not quoted from the manual:
 *   • zero workflow runs with event=release, across 2,000+ runs;
 *   • v2.1238.0 — author github-actions[bot] — has an empty `assets` list;
 *   • agent-addons.yml had carried the trigger since at least 2026-09-03 and
 *     had never once run on a release.
 *
 * So every release shipped without the MSI and without the signed add-ons, and
 * the only visible symptom was a server reporting that no release carries the
 * MSI — which reads as "no release cut yet" rather than "the attach step cannot
 * run". A workflow that cannot be triggered is indistinguishable from one that
 * is merely idle, which is why this is a gate and not a comment.
 *
 * The fix is to CALL them: release.yml invokes each as a reusable workflow with
 * the tag it just created. This pins that, and pins the verification too — an
 * upload's exit code is not proof the asset is on the release.
 *
 * Run: npx tsx tests/release-assets-reach-the-release.test.ts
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
const read = (f: string) => readFileSync(join(WF_DIR, f), "utf8");
const releaseYml = read("release.yml");

// ── Which workflows put assets on a release? Discovered, not listed ──────────
// A hard-coded list would go stale the day a third asset workflow is added —
// and the failure it would miss is silent by construction.
const uploaders = readdirSync(WF_DIR)
  .filter((f) => /\.ya?ml$/.test(f) && f !== "release.yml")
  .filter((f) => /gh release upload/.test(read(f)));

console.log("\n── every workflow that attaches release assets is CALLED by release.yml ──");
ok(uploaders.length >= 2,
  `found ${uploaders.length} workflow(s) that run \`gh release upload\`: ${uploaders.join(", ") || "none"}`);

for (const wf of uploaders) {
  const src = read(wf);

  // 1. release.yml must invoke it. `uses: ./.github/workflows/<file>` is the
  //    only form that runs in the same run as the release that was just cut.
  ok(new RegExp(`uses:\\s*\\./\\.github/workflows/${wf.replace(".", "\\.")}`).test(releaseYml),
    `${wf}: release.yml calls it (a \`release:\` trigger alone NEVER fires for a release cut with the default GITHUB_TOKEN)`);

  // 2. It must accept the tag rather than re-deriving one. Re-deriving from
  //    package.json in a second workflow is how the asset ends up on the wrong
  //    tag after a version bump lands between the two.
  ok(/workflow_call:/.test(src) && /release_tag:/.test(src),
    `${wf}: declares workflow_call with a release_tag input`);

  // 3. Every upload must use that tag. A step still keyed only on
  //    github.event.release.tag_name is a step that cannot run when called.
  const uploadLines = src.split("\n").filter((l) => /gh release upload/.test(l));
  ok(uploadLines.length > 0 && !uploadLines.some((l) => /github\.event\.release\.tag_name/.test(l)),
    `${wf}: the upload names the resolved tag, not github.event.release.tag_name (empty on a workflow_call run)`);
  ok(/inputs\.release_tag \|\| github\.event\.release\.tag_name/.test(src),
    `${wf}: resolves the tag from the input first, falling back to the release event`);

  // 4. An upload's exit code is not proof. Read the release back.
  ok(/gh release view .*--json assets/.test(src),
    `${wf}: verifies the asset is ON the release afterwards — an empty asset list is exactly the failure that went unnoticed`);
}

console.log("\n── release.yml hands over the tag it actually created ──");
{
  ok(/outputs:\s*\n(?:\s+#[^\n]*\n)*\s+tag:\s*\$\{\{\s*steps\.ver\.outputs\.tag\s*\}\}/.test(releaseYml),
    "the release job exposes the tag it resolved as a job output");
  ok(/skip:\s*\$\{\{\s*steps\.gate\.outputs\.skip\s*\}\}/.test(releaseYml),
    "…and whether it skipped, so the asset jobs do not attach to a release this run did not cut");

  const callers = [...releaseYml.matchAll(/uses:\s*\.\/\.github\/workflows\/([\w.-]+)/g)].map((m) => m[1]);
  ok(callers.length === uploaders.length,
    `release.yml calls every uploader (${callers.length} call(s) for ${uploaders.length} uploader(s))`);

  // Read the PARSED job, not a window of text around the `uses:` line. A
  // character slice spanning two adjacent jobs is how an assertion keeps
  // passing against its neighbour after the thing it pins is deleted — proved
  // here: with `if:` removed from the MSI job, a ±400-char window still matched
  // the add-ons job's copy and the gate stayed green.
  const jobs: Record<string, any> = ((loadYaml(releaseYml) as any)?.jobs ?? {});
  for (const wf of uploaders) {
    const entry = Object.entries(jobs).find(([, j]: [string, any]) =>
      typeof j?.uses === "string" && j.uses.endsWith(`/${wf}`));
    ok(!!entry, `${wf}: release.yml has a job whose \`uses:\` names it`);
    if (!entry) continue;
    const [jobName, job] = entry as [string, any];
    const needs = Array.isArray(job.needs) ? job.needs : [job.needs].filter(Boolean);
    ok(needs.includes("release"),
      `${wf}: job "${jobName}" runs after the release exists (needs: release) — got ${JSON.stringify(job.needs)}`);
    ok(String(job.with?.release_tag ?? "").includes("needs.release.outputs.tag"),
      `${wf}: job "${jobName}" is handed needs.release.outputs.tag — got ${JSON.stringify(job.with?.release_tag)}`);
    ok(/needs\.release\.outputs\.skip\s*==\s*'false'/.test(String(job.if ?? "")),
      `${wf}: job "${jobName}" does not run when the release job skipped — got ${JSON.stringify(job.if)}`);
    ok(job.permissions?.contents === "write",
      `${wf}: job "${jobName}" grants contents: write — a reusable workflow cannot exceed its caller's permissions`);
  }
}

console.log("\n── the trigger that looks sufficient and is not ──");
{
  // Kept deliberately: a release published by a HUMAN or a PAT does fire it.
  // What must not happen is a future edit deciding the trigger alone is the
  // mechanism and dropping the call.
  for (const wf of uploaders) {
    const src = read(wf);
    ok(/does not start a workflow run|refuses to start a workflow run|NEVER fires|never fired/i.test(src),
      `${wf}: the file says WHY the release trigger is not the mechanism, so the call is not deleted as redundant`);
  }
  ok(/gh release create/.test(releaseYml) && /GH_TOKEN:\s*\$\{\{\s*github\.token\s*\}\}/.test(releaseYml),
    "release.yml still creates the release with the default token — the condition that makes the call necessary");
}

console.log(`\n  Release assets: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ Every release asset a server downloads is attached by a workflow release.yml actually invokes.");
