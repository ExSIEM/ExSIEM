/**
 * EVERY path that writes to a GitHub Release proves release.yml's provenance.
 *
 * WHAT WENT WRONG
 * ===============
 * ce2c5a0 — "a manual release proves its provenance" — is the commit that
 * hardened release.yml for the 2.1313.0 audit's H-04: dispatch from `main`
 * only, an Actions-API proof that the exact commit passed a push-triggered CI
 * run, a tag derived from package.json rather than typed, a missing CHANGELOG
 * section a hard failure, and the `release` deployment environment named so the
 * owner has somewhere to attach reviewers. All of it correct, and all of it
 * applied to ONE FILE.
 *
 * The same commit left `.github/workflows/agent-msi.yml` and
 * `.github/workflows/agent-addons.yml` byte-for-byte as they were: each still
 * `workflow_dispatch`-able with a caller-typed `release_tag`, each with a
 * `contents: write` job that checked out whatever revision the dispatcher
 * selected and ran `gh release upload … --clobber` against the tag it was
 * handed. So a principal able to dispatch a workflow could replace the
 * privileged Windows MSI, the kernel-telemetry sidecars, their checksums, the
 * add-on manifest and both cosign signatures on an established release — and
 * the add-on job holds an OIDC token, so the replacement signatures would be
 * genuine. Sidecar hashes close nothing when one run writes the package and the
 * hash. The next audit reported it unchanged, as H-01.
 *
 * That is the repository's characteristic failure — a fix reaching one file and
 * not its siblings — which is the reason CLAUDE.md exists at all.
 *
 * WHY THIS GATE IS SHAPED THE WAY IT IS
 * =====================================
 * A gate that pinned release.yml's predicates would have passed in that round.
 * A gate that named agent-msi.yml and agent-addons.yml would pass today and
 * miss the third uploader somebody adds next quarter — and that miss is silent
 * by construction, because the new workflow is green about its own build.
 *
 * So nothing here is listed. The gate WALKS .github/workflows, finds every
 * release write it can recognise — `gh release upload`/`create`/`edit`/`delete`,
 * a `gh api` call against a releases endpoint, and the third-party release
 * actions people reach for — and holds each job it finds to the same rule:
 *
 *   (1) no workflow carrying a release write may take a release tag from a
 *       `workflow_dispatch` input, because a dispatch runs the revision the
 *       dispatcher picked with the tag the dispatcher typed;
 *   (2) the writing job carries `contents: write` and NOTHING ELSE does;
 *   (3) it names the `release` deployment environment, so the owner's required
 *       reviewers and main-only deployment-branch rule stand in front of it;
 *   (4) it is reachable only with a release tag to attach to;
 *   (5) and it proves, in that job, before the write: default-branch origin,
 *       a successful push-triggered run of every release-gating workflow for
 *       the EXACT commit, a source-derived tag, and release notes.
 *
 * The recognisers are themselves checked against synthetic workflows below, so
 * "found nothing, therefore green" cannot happen quietly.
 *
 * Run: npx tsx tests/release-upload-authority.test.ts    (no database)
 */
import { load as loadYaml } from "js-yaml";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WF_DIR = join(ROOT, ".github", "workflows");

/**
 * How a workflow can write to a release. Every shape this repository could
 * plausibly grow, not only the one it has: the whole point is to catch the
 * uploader nobody remembered to add to a list.
 */
const RELEASE_WRITES: Array<[RegExp, string]> = [
  [/gh\s+release\s+(upload|create|edit|delete|delete-asset)/, "gh release write subcommand"],
  [/gh\s+api\b[^\n]*\/releases(\/|\b)/, "gh api against a releases endpoint"],
  [/curl[^\n]*uploads\.github\.com/, "a raw upload to uploads.github.com"],
  // Matched against the parsed `uses:` VALUE as well as the raw line, because
  // stepText() hands over the value — the first draft of this list required the
  // literal "uses:" prefix and therefore saw none of these at all, which is the
  // recogniser failing exactly the way the self-check below exists to catch.
  [/(^|\s)softprops\/action-gh-release/, "softprops/action-gh-release"],
  [/(^|\s)ncipollo\/release-action/, "ncipollo/release-action"],
  [/(^|\s)svenstaro\/upload-release-action/, "svenstaro/upload-release-action"],
  [/(^|\s)actions\/create-release/, "actions/create-release"],
  [/(^|\s)actions\/upload-release-asset/, "actions/upload-release-asset"],
  [/(^|\s)release-drafter\/release-drafter/, "release-drafter"],
  [/(^|\s)goreleaser\/goreleaser-action/, "goreleaser-action"],
];

interface Step { name?: string; uses?: string; run?: string; if?: string; env?: Record<string, unknown>; with?: Record<string, unknown> }
interface Job {
  permissions?: Record<string, unknown> | string;
  environment?: unknown;
  if?: string;
  uses?: string;
  steps?: Step[];
  needs?: string | string[];
}
interface Finding {
  file: string;
  job: string;
  /** Every recognised write in this job, as "<line>: <why>". */
  writes: string[];
  jobText: string;
  jobObj: Job;
}

/** The text of one step — everything a predicate could be written in. */
const stepText = (s: Step) =>
  [s.name, s.uses, s.if, s.run, JSON.stringify(s.env ?? {}), JSON.stringify(s.with ?? {})]
    .filter(Boolean).join("\n");

/**
 * Find every release write, per job, in a set of workflow sources. Pure, so the
 * synthetic self-check below runs the identical code the real tree gets.
 */
function findReleaseWrites(files: Map<string, string>): Finding[] {
  const out: Finding[] = [];
  for (const [file, src] of files) {
    let doc: any;
    try { doc = loadYaml(src); } catch { continue; }
    const lines = src.split("\n");
    for (const [jobName, job] of Object.entries((doc?.jobs ?? {}) as Record<string, Job>)) {
      const steps = Array.isArray(job?.steps) ? job.steps : [];
      const jobText = steps.map(stepText).join("\n");
      const writes: string[] = [];
      for (const [re, why] of RELEASE_WRITES) {
        if (!re.test(jobText)) continue;
        // Report the line so a failure reads as evidence rather than a verdict.
        const at = lines.findIndex((l) => re.test(l));
        writes.push(`${at >= 0 ? `L${at + 1}` : "?"}: ${why}`);
      }
      if (writes.length) out.push({ file, job: jobName, writes, jobText, jobObj: job });
    }
  }
  return out;
}

/** A `workflow_dispatch` input that hands a job a release tag. */
function dispatchTagInputs(src: string): string[] {
  let doc: any;
  try { doc = loadYaml(src); } catch { return []; }
  const on = doc?.on ?? doc?.[true as any] ?? {};
  const inputs = on?.workflow_dispatch?.inputs ?? {};
  return Object.keys(inputs).filter((k) => /tag|release|ref|version/i.test(k));
}

/**
 * The provenance rule, as predicates. Each is satisfied by any of its accepted
 * spellings: release.yml ORIGINATES the tag and the asset workflows RE-PROVE an
 * existing one, so they say the same thing two ways, and pinning one spelling
 * would make the gate a copy of one file rather than a statement of the rule.
 */
const PREDICATES: Array<{ name: string; any: RegExp[]; jobIf?: RegExp[] }> = [
  {
    name: "default-branch origin",
    any: [/compare\/\$?\{?DEFAULT_BRANCH/, /default_branch/],
    jobIf: [/refs\/heads\/main/, /head_branch\s*==\s*'main'/],
  },
  {
    name: "a successful push-triggered CI run for the EXACT candidate commit",
    any: [/actions\/workflows\/(\$wf|ci\.yml)\/runs\?head_sha=/],
  },
  {
    // Either the query says success, or the payload is filtered on it — the
    // second form is what release.yml needs to tell "still running" from
    // "failed" (2.1341.0). What is refused is a proof that accepts any run.
    name: "…keyed on a SUCCESSFUL push-triggered run, not merely 'a run exists'",
    // The success filter has to belong to THIS query. A plain proximity window
    // was satisfied by the platform-lane poll further down the same step, so
    // the payload form is tempered: it may not cross another `gh api` call.
    any: [/status=success&event=push/, /(?:\$wf|ci\.yml)\/runs\?(?:(?!gh api)[\s\S])*?conclusion == "success"/],
  },
  {
    name: "a successful run of the platform lanes for that commit (M-11)",
    any: [/platform-gates\.yml/],
  },
  {
    name: "a SOURCE-DERIVED tag: v<version> as package.json spells it, not the caller's string",
    any: [/contents\/package\.json\?ref=/, /require\('\.\/package\.json'\)\.version/],
  },
  {
    name: "VERSION and package.json agree at that commit",
    any: [/contents\/VERSION\?ref=/, /< VERSION/],
  },
  {
    name: "the release carries notes",
    any: [/release notes/i, /RELEASE_NOTES\.md/, /--json[^\n]*body/],
  },
];

/**
 * A job that writes ONLY to the public release repository: every step that
 * writes names `--repo "$PUBLIC_REPO"` on each write line and authenticates
 * with secrets.EXSIEM_RELEASES_TOKEN, and nothing writes anywhere else.
 */
function crossRepoWriter(j: Job): boolean {
  const steps = Array.isArray(j.steps) ? j.steps : [];
  const writing = steps.filter((s) => RELEASE_WRITES.some(([re]) => re.test(stepText(s))));
  if (writing.length === 0) return false;
  return writing.every((s) => {
    const token = String((s.env as any)?.GH_TOKEN ?? "");
    const lines = String(s.run ?? "").split("\n").filter((l) => RELEASE_WRITES.some(([re]) => re.test(l)));
    return /secrets\.EXSIEM_RELEASES_TOKEN/.test(token) && !/github\.token/.test(token) &&
      lines.length > 0 && lines.every((l) => /--repo "\$PUBLIC_REPO"/.test(l) && !/GITHUB_REPOSITORY/.test(l));
  });
}

console.log("\n══ the recogniser recognises (a walker that finds nothing passes everything) ══");
{
  // Synthetic workflows, not the repository's. If the analyser cannot see a
  // bare uploader in a file written to be seen, nothing below means anything.
  const naive = new Map<string, string>([
    ["evil.yml", `
name: Evil
on:
  workflow_dispatch:
    inputs:
      release_tag: { description: t, required: false, type: string }
jobs:
  ship:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - run: gh release upload "\${{ inputs.release_tag }}" thing.bin --clobber
`],
    ["third-party.yml", `
name: Third party
on: [workflow_dispatch]
jobs:
  ship:
    runs-on: ubuntu-latest
    permissions: { contents: write }
    steps:
      - uses: softprops/action-gh-release@0000000000000000000000000000000000000000
        with: { files: thing.bin }
`],
    ["innocent.yml", `
name: Innocent
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "gh release view is a read, not a write"
      - run: npm test
`],
  ]);
  const found = findReleaseWrites(naive);
  ok(found.some((f) => f.file === "evil.yml"), "a bare `gh release upload` job is found");
  ok(found.some((f) => f.file === "third-party.yml"),
    "…and one that never types `gh`, using softprops/action-gh-release instead");
  ok(!found.some((f) => f.file === "innocent.yml"),
    "…while `gh release view` (a read) and a plain build job are not reported as writes");
  ok(dispatchTagInputs(naive.get("evil.yml")!).includes("release_tag"),
    "a caller-supplied release_tag on workflow_dispatch is detected");
  ok(dispatchTagInputs(naive.get("innocent.yml")!).length === 0,
    "…and a workflow with no dispatch inputs reports none");
  // The rule itself, applied to the naive uploader: it must come out red.
  const evil = found.find((f) => f.file === "evil.yml")!;
  const unmet = PREDICATES.filter((p) => !p.any.some((re) => re.test(evil.jobText)));
  ok(unmet.length === PREDICATES.length,
    `…and the naive uploader satisfies none of the ${PREDICATES.length} provenance predicates (${unmet.length} unmet)`);
  // The cross-repository exception recognises exactly its own shape.
  const xr = (run: string, token: string) => ({ steps: [{ run, env: { GH_TOKEN: token } }] }) as Job;
  ok(crossRepoWriter(xr('gh release upload "$T" f --repo "$PUBLIC_REPO" --clobber', "${{ secrets.EXSIEM_RELEASES_TOKEN }}")),
    "a write to $PUBLIC_REPO with EXSIEM_RELEASES_TOKEN is the cross-repository case");
  ok(!crossRepoWriter(xr('gh release upload "$T" f --repo "$GITHUB_REPOSITORY" --clobber', "${{ secrets.EXSIEM_RELEASES_TOKEN }}")),
    "…a write to THIS repository is not, whatever token it holds");
  ok(!crossRepoWriter(xr('gh release upload "$T" f --repo "$PUBLIC_REPO" --clobber', "${{ github.token }}")),
    "…nor one using this repository's own token");
  ok(!crossRepoWriter(xr('gh release upload "$T" f --repo "$PUBLIC_REPO"\ngh release upload "$T" g --clobber', "${{ secrets.EXSIEM_RELEASES_TOKEN }}")),
    "…nor a step with a second write that names no repository");
}

console.log("\n══ every release write in .github/workflows ══");
const files = new Map<string, string>();
for (const f of readdirSync(WF_DIR).filter((f) => /\.ya?ml$/.test(f))) {
  files.set(f, readFileSync(join(WF_DIR, f), "utf8"));
}
ok(files.size >= 5, `${files.size} workflow file(s) read`);

const findings = findReleaseWrites(files);
for (const f of findings) console.log(`     ${f.file} → job "${f.job}"  [${f.writes.join("; ")}]`);
ok(findings.length >= 3,
  `${findings.length} release-write job(s) discovered — the MSI uploader, the add-on uploader and release.yml's own create, at minimum`);

// The auditor's specific ask: enumerate every `gh release upload`, not just
// release.yml. Counted from raw text, independent of the YAML walk above, so a
// parse that silently skipped a file cannot hide one.
{
  const uploadLines: string[] = [];
  for (const [file, src] of files) {
    src.split("\n").forEach((l, i) => {
      if (/gh\s+release\s+upload/.test(l)) uploadLines.push(`${file}:${i + 1}`);
    });
  }
  console.log(`     raw \`gh release upload\` occurrences: ${uploadLines.join(", ") || "none"}`);
  ok(uploadLines.length >= 2, `${uploadLines.length} \`gh release upload\` line(s) found by raw text scan`);
  const walked = new Set(findings.map((f) => f.file));
  ok(uploadLines.every((l) => walked.has(l.split(":")[0])),
    "…and every file carrying one was also reached by the job walk (no upload hides in an unparsed file)");
}

console.log("\n══ (1) no release write takes its tag from a workflow_dispatch input ══");
for (const file of new Set(findings.map((f) => f.file))) {
  const src = files.get(file)!;
  const inputs = dispatchTagInputs(src);
  if (inputs.length === 0) {
    ok(true, `${file}: workflow_dispatch exposes no tag-like input — a dispatch runs the revision the dispatcher selected, so a tag they also choose would be release authority with nothing behind it`);
    continue;
  }
  // release.yml keeps one deliberately: a `tag` the dispatcher may type as a
  // CONFIRMATION, refused unless it equals the tag derived from package.json.
  // That is a different thing from a tag the workflow obeys, and the difference
  // is a hard comparison in the file — so the test is for the comparison, not
  // for the absence of the input.
  for (const name of inputs) {
    const refuses = /"\$INPUT_TAG" != "\$TAG"/.test(src) && /exit 1/.test(src);
    ok(refuses,
      `${file}: the workflow_dispatch input \`${name}\` is a confirmation, not a choice — the file refuses any value that is not the source-derived tag`);
    // …and the WRITE STEP itself may not interpolate it. The job may well read
    // the input — release.yml's `ver` step takes it as $INPUT_TAG precisely so
    // it can refuse a mismatch — but `gh release create \"${inputs.tag}\"` would
    // be the input deciding the tag, which is the thing being forbidden.
    const offenders: string[] = [];
    for (const f of findings.filter((w) => w.file === file)) {
      for (const st of f.jobObj.steps ?? []) {
        const t = stepText(st);
        if (!RELEASE_WRITES.some(([re]) => re.test(t))) continue;
        if (new RegExp(`inputs\\.${name}\\b`).test(t)) offenders.push(`${f.job}/${st.name ?? "step"}`);
      }
    }
    ok(offenders.length === 0,
      `${file}: the release write names the source-derived tag, not \`inputs.${name}\`${offenders.length ? ` (offenders: ${offenders.join(", ")})` : ""}`);
  }
}

console.log("\n══ (2) contents: write is confined to the writing job ══");
/** A job's EFFECTIVE contents permission: its own block, else the workflow's. */
function contentsWrite(doc: any, job: Job): boolean {
  const own = typeof job.permissions === "object" ? (job.permissions as any)?.contents : undefined;
  if (own !== undefined) return own === "write";
  const wf = typeof doc?.permissions === "object" ? (doc.permissions as any)?.contents : undefined;
  return wf === "write";
}
for (const [file, src] of files) {
  const doc: any = loadYaml(src);
  const jobs = Object.entries((doc?.jobs ?? {}) as Record<string, Job>);
  const writeJobs = jobs.filter(([, j]) => contentsWrite(doc, j)).map(([n]) => n);
  const writers = new Set(findings.filter((f) => f.file === file).map((f) => f.job));
  // A caller job hands `contents: write` DOWN to a reusable workflow; the write
  // happens there and that job is held to the rule in its own file.
  const delegating = new Set(
    jobs.filter(([, j]) => typeof j.uses === "string" && j.uses.startsWith("./.github/workflows/")).map(([n]) => n));
  const stray = writeJobs.filter((n) => !writers.has(n) && !delegating.has(n));
  ok(stray.length === 0,
    `${file}: no job ends up with contents: write — by its own block or inherited from the workflow — unless it writes to a release or calls a workflow that does (stray: ${stray.join(", ") || "none"})`);
}

console.log("\n══ (3)–(5) each writing job: protected environment, tag-gated, provenance proved ══");
for (const f of findings) {
  const j = f.jobObj;
  const envName = typeof j.environment === "string" ? j.environment : (j.environment as any)?.name;
  ok(envName === "release",
    `${f.file} "${f.job}": runs in the \`release\` deployment environment — got ${JSON.stringify(j.environment ?? null)}. It is the only place required reviewers and a main-only deployment-branch rule can be attached, and those are what stop a branch revision reaching this job at all.`);

  const wfDoc: any = loadYaml(files.get(f.file) ?? "");
  // ONE exception, and it is narrower, not looser: a job whose every write goes
  // to the PUBLIC release repository (publish-public-release.yml) writes with
  // that repository's own token and needs no write here at all. It must then
  // hold contents: READ — least privilege is the point — and every write step
  // must carry that token and name that repository. Everything else in this
  // rule (environment, tag gate, the full provenance proof first) still applies.
  if (crossRepoWriter(j)) {
    ok(!contentsWrite(wfDoc, j) && (j.permissions as any)?.contents === "read",
      `${f.file} "${f.job}": writes only to the public release repository with EXSIEM_RELEASES_TOKEN, and holds contents: READ here`);
  } else {
    ok(contentsWrite(wfDoc, j),
      `${f.file} "${f.job}": holds contents: write — the authority the rest of this rule guards`);
  }

  const cond = String(j.if ?? "");
  ok(/release_tag != ''/.test(cond) || /event_name == 'release'/.test(cond) || /skip == 'false'/.test(cond) || /steps\.gate/.test(f.jobText),
    `${f.file} "${f.job}": is reachable only when there is a release to write to — got if: ${JSON.stringify(j.if ?? null)}`);

  for (const p of PREDICATES) {
    const inSteps = p.any.some((re) => re.test(f.jobText));
    const inIf = (p.jobIf ?? []).some((re) => re.test(cond));
    ok(inSteps || inIf, `${f.file} "${f.job}": proves ${p.name}`);
  }

  // Order matters: a proof that runs after the upload is a report, not a gate.
  const steps = Array.isArray(j.steps) ? j.steps : [];
  const writeAt = steps.findIndex((s) => RELEASE_WRITES.some(([re]) => re.test(stepText(s))));
  const proofAt = steps.findIndex((s) => /head_sha=/.test(stepText(s)));
  ok(proofAt >= 0 && writeAt >= 0 && proofAt < writeAt,
    `${f.file} "${f.job}": the provenance proof runs BEFORE the write (proof step ${proofAt}, write step ${writeAt})`);

  // …and it must not be neutralised by a swallowed exit.
  const swallowed = steps.filter((s) => "continue-on-error" in (s as any) || /\|\|\s*true/.test(s.run ?? ""));
  ok(swallowed.length === 0,
    `${f.file} "${f.job}": no step swallows its exit status${swallowed.length ? ` — ${swallowed.map((s) => s.name ?? s.run).join("; ")}` : ""}`);
}

console.log("\n══ the two asset workflows re-prove provenance in the same words ══");
{
  // Not a style rule. Two proofs that drifted apart would be two different
  // rules, and the weaker one is the one an attacker uses — which is precisely
  // how agent-msi.yml and agent-addons.yml came to differ from release.yml.
  const proofOf = (file: string): string | null => {
    const doc: any = loadYaml(files.get(file) ?? "");
    for (const j of Object.values((doc?.jobs ?? {}) as Record<string, Job>)) {
      for (const s of j.steps ?? []) if (/head_sha=/.test(s.run ?? "")) return (s.run ?? "").trim();
    }
    return null;
  };
  const a = proofOf("agent-msi.yml");
  const b = proofOf("agent-addons.yml");
  ok(!!a && !!b, "both asset workflows carry a provenance proof step");
  ok(!!a && a === b,
    "…and the two are character-for-character identical, so neither can quietly become the weaker path");
}

console.log("\n══ release.yml still hands the tag it cut to the asset workflows ══");
{
  const rel = files.get("release.yml") ?? "";
  const doc: any = loadYaml(rel);
  const callers = Object.entries((doc?.jobs ?? {}) as Record<string, Job>)
    .filter(([, j]) => typeof j.uses === "string" && j.uses.startsWith("./.github/workflows/"));
  ok(callers.length >= 2, `release.yml calls ${callers.length} reusable asset workflow(s)`);
  for (const [name, j] of callers) {
    ok((j.permissions as any)?.actions === "read",
      `release.yml "${name}": grants actions: read — the called workflow's proof lists CI runs, and a reusable workflow cannot exceed its caller's permissions`);
  }
}

console.log(`\n  Release upload authority: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ Every path that can write a release asset proves the same provenance release.yml proves before it cuts the tag.");
