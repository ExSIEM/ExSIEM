/**
 * A manual release dispatch cannot bypass the provenance the automatic path
 * enforces.
 *
 * release.yml's automatic path is careful: it fires off a successful CI run
 * that was a push to THIS repository's main, and releases that run's head_sha.
 * Its manual path was not (2.1313.0 audit, H-04). `workflow_dispatch` was
 * admitted unconditionally, so the dispatcher chose the ref; the commit was
 * whatever github.sha resolved to on it; the `tag` input was accepted if it
 * merely looked like `v[0-9]*`; and a CHANGELOG with no section for the
 * version was replaced by a stub. A principal allowed to dispatch workflows
 * could publish a release from an arbitrary workflow-bearing branch without
 * proving the commit had passed CI or matched the package version — and the
 * tag is the one part of a release that cannot be corrected afterwards.
 *
 * What this pins, reading the PARSED job rather than a window of text:
 *
 *   (a) the job runs in the `release` deployment environment, so the owner
 *       has somewhere to attach required reviewers and a main-only
 *       deployment-branch rule (those rules cannot be declared from the file);
 *   (b) dispatch is admitted only from refs/heads/main, releases github.sha,
 *       and a step proves — via the API, on both paths — that a successful
 *       push-triggered CI run exists for that exact commit, before checkout;
 *   (c) the tag is v<package.json version>, VERSION must agree with it, and an
 *       explicit `tag` input that names anything else fails the job;
 *   (d) a missing CHANGELOG section is a failure, with no stub fallback.
 *
 * Plus the automatic path's own checks, which must all still be there.
 *
 * Run: npx tsx tests/release-workflow-provenance.test.ts
 */
import { load as loadYaml } from "js-yaml";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const rel = readFileSync(join(ROOT, ".github", "workflows", "release.yml"), "utf8");
const doc: any = loadYaml(rel);
const job: any = doc?.jobs?.release;
const steps: any[] = Array.isArray(job?.steps) ? job.steps : [];
const run = (s: any) => String(s?.run ?? "");
const at = (s: any) => steps.indexOf(s);
// js-yaml 4 reads `on` as a string key; older schemas read it as boolean true.
const triggers: any = doc?.on ?? doc?.[true as any] ?? {};

console.log("\n── (a) the release job runs in a protected environment ──");
{
  ok(!!job, "release.yml has a `release` job");
  ok(job?.environment === "release" || job?.environment?.name === "release",
    `the job declares environment: release — got ${JSON.stringify(job?.environment)}`);
  ok(/Settings → Environments/.test(rel) && /required reviewers/i.test(rel),
    "…and the file says the protection rules live in Settings → Environments, so nobody deletes the line as a no-op");
}

console.log("\n── (b) dispatch is admitted only from main, and only for a commit CI passed ──");
{
  const cond = String(job?.if ?? "").replace(/\s+/g, " ");
  ok(/github\.event_name == 'workflow_dispatch' && github\.ref == 'refs\/heads\/main'/.test(cond),
    "the job condition admits workflow_dispatch only when github.ref is refs/heads/main");
  ok(!/github\.event_name == 'workflow_dispatch' \|\|/.test(cond) && !/\|\| github\.event_name == 'workflow_dispatch'/.test(cond),
    "…and never as a bare disjunct (the unconditional admission is gone)");
  for (const c of [
    "workflow_run.conclusion == 'success'",
    "workflow_run.event == 'push'",
    "workflow_run.head_branch == 'main'",
    "workflow_run.head_repository.full_name == github.repository",
  ]) ok(cond.includes(c), `the automatic path still requires ${c}`);

  const sha = steps.find((s) => s?.id === "sha");
  ok(!!sha, "a step with id `sha` resolves the commit to release");
  ok(/workflow_dispatch\)\s*SHA="\$\{\{ github\.sha \}\}"/.test(run(sha)),
    "on dispatch the commit is github.sha — the head of the ref the condition already required to be main");
  ok(/workflow_run\)\s*SHA="\$\{\{ github\.event\.workflow_run\.head_sha \}\}"/.test(run(sha)),
    "on workflow_run it is the green run's head_sha");
  ok(!/head_sha \|\| github\.sha/.test(run(sha)),
    "…chosen per event, not by a fallback expression that reads as either");

  const proof = steps.find((s) => /gh api/.test(run(s)) && /actions\/workflows\/ci\.yml\/runs/.test(run(s)));
  ok(!!proof, "a step asks the Actions API for CI runs of the candidate commit");
  const p = run(proof);
  ok(/head_sha=\$SHA/.test(p), "…keyed on the exact commit (head_sha=), not a branch");
  // "Succeeded" may be asked of the API (status=success) or of the payload
  // (a jq select on conclusion). The second form is what lets the step tell a
  // run still in flight from one that failed, which it must do since 2.1341.0:
  // `Platform gates` is in the trigger list, so a release run can start while
  // CI is still running and a single question answered "no successful run"
  // for a commit whose CI simply had not finished. What must NOT be true is
  // that any run counts — that is the property, and either spelling keeps it.
  ok(/status=success/.test(p) || /conclusion == "success"/.test(p),
    "…that concluded successfully, asked of the query or of the payload");
  ok(/event=push/.test(p), "…and were push-triggered, so a pull_request run over the same tree cannot stand in");
  ok((/-lt 1/.test(p) || /-ge 1/.test(p)) && /exit 1/.test(p),
    "…and fails the job rather than proceeding when there is none");
  ok(!!proof && !proof.if, "…on both trigger paths — no `if:` narrows it to one");
  const checkout = steps.find((s) => /^actions\/checkout@/.test(String(s?.uses ?? "")));
  ok(!!checkout && !!proof && at(sha) < at(proof) && at(proof) < at(checkout),
    "…after the commit is resolved and before anything is checked out");
  ok(String(checkout?.with?.ref ?? "") === "${{ steps.sha.outputs.sha }}",
    "the checkout is of that exact commit");
  ok(/Proof|prove|proves/i.test(String(proof?.name ?? "")) || /push-triggered CI run/i.test(String(proof?.name ?? "")),
    "the step's name says what it proves, so the run log reads as evidence");
}

console.log("\n── (c) the tag is the package version, and the input may only agree ──");
{
  const ver = steps.find((s) => s?.id === "ver");
  ok(!!ver, "a step with id `ver` resolves the tag");
  const v = run(ver);
  ok(!/TAG="\$\{\{\s*inputs\.tag\s*\}\}"/.test(v), "the tag is never taken from the input");
  ok(String(ver?.env?.INPUT_TAG ?? "") === "${{ inputs.tag }}",
    "the input reaches the step as an environment variable, not interpolated into the script");
  ok(/require\('\.\/package\.json'\)\.version/.test(v) && /TAG="v\$PKG_VERSION"/.test(v),
    "the tag is v<package.json version>");
  ok(/< VERSION/.test(v) && /"\$PKG_VERSION" != "\$FILE_VERSION"/.test(v),
    "VERSION must agree with package.json — tools/release-notes.mjs writes both, so disagreement means a hand-cut version");
  ok(/"\$INPUT_TAG" != "\$TAG"/.test(v), "an explicit input that names any other tag fails the job");
  ok(!/v\[0-9\]\*\)\s*;;/.test(v), "the loose `v[0-9]*` acceptance is gone");
  ok((v.match(/exit 1/g) ?? []).length >= 3, "each disagreement is a hard failure");
  ok(/Confirmation only/i.test(String(triggers?.workflow_dispatch?.inputs?.tag?.description ?? "")),
    "the dispatch dialog says the input is a confirmation, not a choice");
}

console.log("\n── (d) a missing CHANGELOG section fails instead of being stubbed ──");
{
  const notes = steps.find((s) => /CHANGELOG/.test(String(s?.name ?? "")));
  ok(!!notes, "a step extracts the release notes from CHANGELOG.md");
  const n = run(notes);
  ok(!/using a stub/.test(n) && !/See CHANGELOG\.md for details/.test(n),
    "no stub-notes fallback remains");
  ok(/\[ ! -s RELEASE_NOTES\.md \]/.test(n) && /exit 1/.test(n),
    "an empty extraction exits 1");
  ok(n.indexOf("exit 1") < n.indexOf("head -20"),
    "…before the notes preview, so the failure is not decorated as success");
  ok(/rel(ease)?-notes\.mjs/.test(n), "…and the message names the tool that writes the section");
  ok(String(notes?.if ?? "").includes("steps.gate.outputs.skip == 'false'"),
    "still only on a release that will actually be cut");
  ok(!/using a stub|See CHANGELOG\.md for details/.test(rel), "the stub text appears nowhere in the file");
}

console.log("\n── the release targets the proven commit ──");
{
  const create = steps.find((s) => /gh release create/.test(run(s)));
  ok(!!create && /--target "\$\{\{ steps\.sha\.outputs\.sha \}\}"/.test(run(create)),
    "gh release create targets steps.sha.outputs.sha — the commit the API check was about");
  ok(!!create && /--notes-file RELEASE_NOTES\.md/.test(run(create)),
    "…with the notes the CHANGELOG step extracted");
}

console.log("\n── the process document says so ──");
{
  const contributing = readFileSync(join(ROOT, "CONTRIBUTING.md"), "utf8");
  const section = contributing.slice(contributing.indexOf("## Releasing"));
  ok(section.length > 0, "CONTRIBUTING.md has a Releasing section");
  ok(/only from `main`|from `main` only/.test(section), "…which says the manual dispatch runs only from main");
  ok(/Settings → Environments/.test(section) && /required reviewers/i.test(section),
    "…and where the environment's protection rules are set");
}

console.log("\n── (g) an early run stops green; only the last lane's run releases ──");
{
  // Each gating lane starts a release run when it finishes. The early runs used
  // to wait 30 minutes for CI (~36) and fail, so nearly every push showed a red
  // Release that meant nothing. The `lanes` job decides instead, without waiting.
  const lanes: any = doc?.jobs?.lanes;
  const l = (Array.isArray(lanes?.steps) ? lanes.steps : []).map(run).join("\n");
  ok(!!lanes, "release.yml has a `lanes` job");
  ok(job?.needs === "lanes" || (Array.isArray(job?.needs) && job.needs.includes("lanes")), "the release job needs it");
  const cond = String(job?.if ?? "").replace(/\s+/g, " ");
  ok(/github\.repository && needs\.lanes\.outputs\.ready == 'true'\)/.test(cond),
    "…and the automatic path releases only when it says every lane is done");
  ok(/github\.event_name == 'workflow_dispatch' && github\.ref == 'refs\/heads\/main'\) \|\|/.test(cond),
    "…while a manual dispatch is not held to it (it keeps the release job's own waiting proofs)");
  for (const wf of ["ci.yml", "platform-gates.yml", "security-scan.yml", "fresh-db-smoke.yml"]) {
    ok(l.includes(wf), `lanes asks about ${wf}`);
  }
  ok(/head_sha=\$SHA&event=push/.test(l), "…for the exact commit, push-triggered runs only");
  ok(/::error::\$wf failed/.test(l) && /exit 1/.test(l), "a lane that failed fails the run, so a red lane is never hidden");
  ok(!/sleep|deadline/.test(l), "lanes never waits: a lane still running is left to its own completion");
  ok(/"\$EVENT" != "workflow_run"[\s\S]{0,80}ready=true/.test(l), "a manual dispatch is always ready here");
}

console.log(`\n  Release provenance: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ A release — automatic or dispatched — names a commit on main that CI passed, at the version the tree declares.");
