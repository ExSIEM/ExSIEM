/** ExSIEM — release regression test. */
/**
 * A published release that is missing assets can be repaired, latest.json is
 * never written for an incomplete release, and the release proof covers every
 * workflow main requires — at the write boundary too.
 *
 * 2.1402.0 audit (assessment 110):
 *
 * RG-07 — release.yml publishes the release FIRST and attaches the MSI and the
 * add-ons afterwards. A transient signing/upload failure left a published
 * release without them, and every later run of Release saw "already released",
 * set skip=true and gated the asset and public-publish calls off — so nothing
 * ever repaired it. The public publisher, meanwhile, copied whatever existed
 * and could write a latest.json whose `files` list was empty.
 *
 * RG-08 — security-scan.yml (gitleaks + Semgrep) and fresh-db-smoke.yml (a clean
 * PostgreSQL 16/18 schema push) ran on every push but no release proof asked
 * about them. release.yml's own proof is held by
 * tests/release-gates-are-prerequisites.test.ts, which derives the gating set
 * from the ruleset; THIS file holds the three write-boundary re-proofs, the
 * ruleset contexts, and the main-commit concurrency those lanes now need.
 *
 * The gate and publish steps are EXECUTED (extracted from the workflow YAML)
 * against a stub `gh`, not merely pattern-matched.
 *
 * Cannot be proved here: a real Actions run or the live ruleset (the committed
 * JSON is a declaration the owner applies — see CONTRIBUTING.md).
 *
 * Run: npx tsx tests/a-release-missing-assets-is-repaired-not-skipped.test.ts
 */
import { load as loadYaml } from "js-yaml";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, chmodSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";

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

const TAG = "v1.2.3";
const CANDIDATE = "c".repeat(40);
const TAGGED = "a".repeat(40);
const FULL = [
  "ExSIEMAgent-1.29.7.msi", "ExSIEMAgent-1.29.7.msi.sha256",
  "exsiem-ktel-ebpf-linux-amd64", "SHA256SUMS", "SHA256SUMS.sig", "SHA256SUMS.pem",
  "addons-manifest.json", "addons-manifest.json.sig", "addons-manifest.json.pem",
];

function runStep(script: string, env: Record<string, string>, ghScript: string, cwd?: string) {
  const dir = mkdtempSync(join(tmpdir(), "rg-rel-"));
  try {
    writeFileSync(join(dir, "gh"), ghScript);
    chmodSync(join(dir, "gh"), 0o755);
    const out = join(dir, "out.txt"), summary = join(dir, "summary.md");
    writeFileSync(out, ""); writeFileSync(summary, "");
    const r = spawnSync("bash", ["-c", script], {
      cwd: cwd ?? dir,
      env: { PATH: `${dir}:${process.env.PATH}`, GITHUB_REPOSITORY: "o/r", GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: summary, GH_TOKEN: "x", ...env },
      encoding: "utf8",
    });
    const outputs: Record<string, string> = {};
    for (const l of readFileSync(out, "utf8").split("\n")) { const i = l.indexOf("="); if (i > 0) outputs[l.slice(0, i)] = l.slice(i + 1); }
    return { code: r.status, log: `${r.stdout}\n${r.stderr}`, outputs };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// ── RG-07: the release.yml gate, executed ────────────────────────────────────
console.log("\n══ RG-07: an existing release missing assets is repaired on dispatch, from the TAGGED commit ══");
const relDoc = parse(read("release.yml"));
const gate = (relDoc?.jobs?.release?.steps ?? []).find((s: any) => s.id === "gate");
ok(!!gate && !/\$\{\{/.test(String(gate?.run ?? "")),
  "release.yml's gate step exists and reads its inputs from env (so it can be executed here verbatim)");
function gateGh(exists: boolean, assets: string[]) {
  return `#!/usr/bin/env bash
args="$*"
case "$args" in
  "release view ${TAG} --repo o/r") ${exists ? "exit 0" : "exit 1"} ;;
  "release view ${TAG} --repo o/r --json assets --jq .assets[].name") printf '%s\\n' ${assets.map((a) => `'${a}'`).join(" ")} ;;
  "api repos/o/r/git/ref/tags/${TAG}") echo '{"object":{"type":"commit","sha":"${TAGGED}"}}' ;;
  *) echo "stub gh: unexpected call: $args" >&2; exit 97 ;;
esac
`;
}
const gateEnv = (event: string) => ({ TAG, CANDIDATE_SHA: CANDIDATE, EVENT: event });
{
  const fresh = runStep(String(gate?.run), gateEnv("workflow_run"), gateGh(false, []));
  ok(fresh.code === 0 && fresh.outputs.skip === "false" && fresh.outputs.repair === "false" && fresh.outputs.release_sha === CANDIDATE,
    `no release yet → skip=false, release_sha = the proved candidate (${JSON.stringify(fresh.outputs)})`);

  const complete = runStep(String(gate?.run), gateEnv("workflow_dispatch"), gateGh(true, FULL));
  ok(complete.code === 0 && complete.outputs.skip === "true" && complete.outputs.repair === "false",
    `released with every required asset → nothing to do (${JSON.stringify(complete.outputs)})`);

  const partial = FULL.filter((f) => !f.endsWith(".msi") && !f.endsWith(".msi.sha256"));
  const repair = runStep(String(gate?.run), gateEnv("workflow_dispatch"), gateGh(true, partial));
  ok(repair.code === 0 && repair.outputs.skip === "true" && repair.outputs.repair === "true",
    `released WITHOUT the MSI, dispatched → repair=true (${JSON.stringify(repair.outputs)})`);
  ok(repair.outputs.release_sha === TAGGED,
    "…building the commit the existing tag points at, never the (possibly later) candidate");

  const auto = runStep(String(gate?.run), gateEnv("workflow_run"), gateGh(true, partial));
  ok(auto.code === 0 && auto.outputs.repair === "false" && /::warning::.*MISSING required assets/.test(auto.log),
    "…while the automatic path does not rebuild on every push but WARNS, naming what is missing and how to repair");

  const noAddons = runStep(String(gate?.run), gateEnv("workflow_dispatch"), gateGh(true, FULL.filter((f) => f !== "addons-manifest.json.sig")));
  ok(noAddons.outputs.repair === "true", "a single missing add-on signature is enough to trigger a repair");
}

console.log("\n══ RG-07: the asset and public-publish calls run on a repair ══");
{
  for (const job of ["attach-agent-msi", "attach-agent-addons", "publish-public-release"]) {
    const cond = String(relDoc?.jobs?.[job]?.if ?? "");
    ok(/needs\.release\.outputs\.repair == 'true'/.test(cond),
      `release.yml ${job} runs when the release job asks for a repair (if: ${cond})`);
  }
  ok(/steps\.gate\.outputs\.repair/.test(String(relDoc?.jobs?.release?.outputs?.repair ?? "")),
    "the release job exports `repair`");
  const create = (relDoc?.jobs?.release?.steps ?? []).find((s: any) => /gh release create/.test(String(s?.run ?? "")));
  ok(String(create?.if ?? "") === "steps.gate.outputs.skip == 'false'",
    "a repair never creates (or re-targets) a release: `gh release create` still runs only when none exists");
}

// ── RG-07: the public publisher's mandatory set, executed ────────────────────
console.log("\n══ RG-07: latest.json is never written for an incomplete release ══");
const pubDoc = parse(read("publish-public-release.yml"));
const collect = (pubDoc?.jobs?.publish?.steps ?? []).find((s: any) => /Collect the release files/.test(String(s?.name ?? "")));
function pubCase(files: Record<string, string>) {
  const src = mkdtempSync(join(tmpdir(), "rg-assets-"));
  const work = mkdtempSync(join(tmpdir(), "rg-work-"));
  try {
    for (const [n, c] of Object.entries(files)) writeFileSync(join(src, n), c);
    const gh = `#!/usr/bin/env bash
if [ "$1 $2" = "release view" ]; then ls -1 "${src}"; exit 0; fi
if [ "$1 $2" = "release download" ]; then
  while [ $# -gt 0 ]; do case "$1" in --dir) d="$2"; shift 2;; --pattern) p="$2"; shift 2;; *) shift;; esac; done
  cp "${src}/$p" "$d/"; exit 0
fi
echo "stub gh: unexpected call: $*" >&2; exit 97
`;
    return runStep(String(collect?.run), { RELEASE_TAG: TAG }, gh, work);
  } finally { rmSync(src, { recursive: true, force: true }); rmSync(work, { recursive: true, force: true }); }
}
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
function bundle(): Record<string, string> {
  const bin = "ELF-sidecar-bytes";
  const msi = "MSI-bytes";
  return {
    "exsiem-ktel-ebpf-linux-amd64": bin,
    "SHA256SUMS": `${sha(bin)}  exsiem-ktel-ebpf-linux-amd64\n`,
    "SHA256SUMS.sig": "sig", "SHA256SUMS.pem": "pem",
    "addons-manifest.json": "{}", "addons-manifest.json.sig": "sig", "addons-manifest.json.pem": "pem",
    "ExSIEMAgent-1.29.7.msi": msi, "ExSIEMAgent-1.29.7.msi.sha256": `${sha(msi)}  ExSIEMAgent-1.29.7.msi`,
    "RELEASE_NOTES.md": "never published",
  };
}
{
  ok(!!collect, "publish-public-release.yml has the collect step");
  const full = pubCase(bundle());
  ok(full.code === 0, `a complete release is published (exit ${full.code})${full.code ? "\n" + full.log.slice(-500) : ""}`);
  ok(/not published \(not on the allow-list\): RELEASE_NOTES\.md/.test(full.log), "…and the allow-list still holds back anything unnamed");

  const noMsi = bundle(); delete noMsi["ExSIEMAgent-1.29.7.msi"]; delete noMsi["ExSIEMAgent-1.29.7.msi.sha256"];
  const r1 = pubCase(noMsi);
  ok(r1.code === 0 && /::warning::.*no signed Windows MSI/.test(r1.log),
    "no MSI (signing not configured) → the add-ons publish, and the omission is stated, not hidden");

  const noSig = bundle(); delete noSig["addons-manifest.json.sig"];
  const r2 = pubCase(noSig);
  ok(r2.code !== 0 && /addons-manifest\.json\.sig is not on/.test(r2.log), "a missing add-on signature → refused before latest.json");

  const nothing = pubCase({ "RELEASE_NOTES.md": "x" });
  ok(nothing.code !== 0, "a release carrying no allow-listed file at all → refused (no empty `files` manifest)");

  const empty = bundle(); empty["SHA256SUMS.pem"] = "";
  const r3 = pubCase(empty);
  ok(r3.code !== 0 && /is empty/.test(r3.log), "an empty file → refused");

  const tampered = bundle(); tampered["exsiem-ktel-ebpf-linux-amd64"] = "different-bytes";
  const r4 = pubCase(tampered);
  ok(r4.code !== 0 && /does not match, SHA256SUMS|not listed in, or does not match/.test(r4.log), "a sidecar that does not match SHA256SUMS → refused");

  const latest = (pubDoc?.jobs?.publish?.steps ?? []).find((s: any) => /latest\.json/.test(String(s?.name ?? "")));
  ok(/if \(!files\.length\) throw/.test(String(latest?.run ?? "")),
    "the latest.json writer itself refuses an empty file list (no '(none yet)' placeholder manifest)");
}

// ── RG-08: the write boundaries and the ruleset ──────────────────────────────
console.log("\n══ RG-08: every write boundary re-proves the SAME gating set release.yml proves ══");
const ruleset = JSON.parse(readFileSync(join(ROOT, ".github", "rulesets", "main-ci-gate.json"), "utf8"));
const contexts: string[] = (ruleset.rules ?? []).filter((r: any) => r.type === "required_status_checks")
  .flatMap((r: any) => (r.parameters?.required_status_checks ?? []).map((c: any) => c.context));
{
  for (const c of ["gitleaks", "semgrep", "fresh-db-smoke (PostgreSQL 16)", "fresh-db-smoke (PostgreSQL 18)"]) {
    ok(contexts.includes(c), `the committed ruleset requires "${c}"`);
  }
  for (const [file, job] of [["agent-msi.yml", "attach-to-release"], ["agent-addons.yml", "attach-to-release"], ["publish-public-release.yml", "publish"]] as const) {
    const step = (parse(read(file))?.jobs?.[job]?.steps ?? []).find((s: any) => /Prove the target release/.test(String(s?.name ?? "")));
    const loop = /for wf in ([^;]+); do/.exec(String(step?.run ?? ""))?.[1]?.trim().split(/\s+/) ?? [];
    for (const wf of ["ci.yml", "platform-gates.yml", "security-scan.yml", "fresh-db-smoke.yml"]) {
      ok(loop.includes(wf), `${file} ${job}: the provenance loop asks about ${wf}`);
    }
  }
}

console.log("\n══ RG-08: a main commit of a now-gating lane gets a verdict (never cancelled or evicted) ══");
{
  for (const file of ["security-scan.yml", "fresh-db-smoke.yml"]) {
    const conc = parse(read(file))?.concurrency ?? {};
    ok(/github\.ref == 'refs\/heads\/main' && github\.sha/.test(String(conc.group ?? "")),
      `${file}: one concurrency group per main commit (a queued main run is not evicted by the next push)`);
    ok(/github\.ref != 'refs\/heads\/main'/.test(String(conc["cancel-in-progress"] ?? "")),
      `${file}: cancel-in-progress excludes main`);
  }
}

console.log(`\n  Release repair / mandatory assets / gating set: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ A release missing assets is repaired from its own commit, latest.json waits for the mandatory set, and every gate main requires is re-proved at every write.");
