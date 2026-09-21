/**
 * A release cannot publish an unsigned privileged MSI, and a server cannot
 * cache a local one that nothing authenticated.
 *
 * WHY THIS EXISTS
 * ===============
 * The MSI installs a SYSTEM-level scheduled task on every Windows endpoint it
 * reaches. ce2c5a0 gave agent-msi.yml a genuinely strong signing path —
 * SHA-256, RFC 3161 timestamp, `signtool verify /pa`, an exact expected-subject
 * check, sidecar written after signing — and made the whole of it conditional
 * on `secrets.MSI_SIGNING_PFX_BASE64` being configured. With no certificate the
 * workflow announced "the MSI will be UNSIGNED", exited 0, and uploaded it to
 * the release anyway. The same round made `tools/fetch-agent-msi.sh` verify an
 * Authenticode signer only when `EXSIEM_MSI_EXPECTED_SIGNER` named one, and
 * left `--from` caching a package with no checksum at all after a single
 * WARNING line. The 2.1339.0 audit reported the lot as M-07: in a default
 * configuration a privileged endpoint package could be released, and cached,
 * with nothing authenticating its publisher.
 *
 * THE PART THAT WAS RIGHT AND STAYS
 * =================================
 * CI still does not generate a certificate of its own. A throwaway key would
 * make every MSI "signed" and authenticate nobody — a solved-looking problem
 * with none of the trust — and agent-msi.yml's header has said so from the
 * start. What changed is WHERE unsigned is tolerated: a push or pull-request
 * build has nothing to attach and nobody installs it, so it stays unsigned and
 * green; a build that attaches to a release refuses. The failure mode is a
 * release with no MSI asset, never a release carrying an unauthenticated
 * installer.
 *
 * Run: npx tsx tests/release-msi-signing-required.test.ts    (no database)
 */
import { load as loadYaml } from "js-yaml";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const msiSrc = readFileSync(join(ROOT, ".github", "workflows", "agent-msi.yml"), "utf8");
const fetchSrc = readFileSync(join(ROOT, "tools", "fetch-agent-msi.sh"), "utf8");
const serverSrc = readFileSync(join(ROOT, "server", "agentMsi.ts"), "utf8");
const doc: any = loadYaml(msiSrc);

interface Step { id?: string; name?: string; uses?: string; run?: string; if?: string; env?: Record<string, unknown> }
const jobs: Record<string, any> = doc?.jobs ?? {};
const buildSteps: Step[] = jobs["build-msi"]?.steps ?? [];
const attachJob = Object.entries(jobs).find(([, j]: [string, any]) =>
  (j?.steps ?? []).some((s: Step) => /gh release upload/.test(s.run ?? "")));
const attachSteps: Step[] = (attachJob?.[1]?.steps ?? []) as Step[];

console.log("\n══ the build decides signing against whether it will publish ══");
{
  const signing = buildSteps.find((s) => s.id === "signing");
  ok(!!signing, "the build has a step with id `signing` that decides whether material is configured");
  const env = (signing?.env ?? {}) as Record<string, string>;
  const forRelease = String(env.FOR_RELEASE ?? "");
  ok(/inputs\.release_tag != ''/.test(forRelease) && /github\.event_name == 'release'/.test(forRelease),
    `…and it is told whether this run will attach to a release — got FOR_RELEASE: ${JSON.stringify(env.FOR_RELEASE ?? null)}`);
  const run = String(signing?.run ?? "");
  ok(/FOR_RELEASE -eq 'true'/.test(run) && /throw /.test(run),
    "…and THROWS when it would publish with no signing material, instead of announcing an unsigned build");
  // The refusal has to be inside the no-certificate branch, not merely present.
  const noPfx = run.slice(run.indexOf("if (-not $env:PFX_B64)"));
  ok(noPfx.length > 0 && noPfx.indexOf("throw") >= 0 && noPfx.indexOf("throw") < noPfx.indexOf('"enabled=false"'),
    "…in the branch where no certificate is configured, before it records enabled=false");
  ok(/enabled=false/.test(run) && /UNSIGNED/.test(run),
    "a push/PR build still records enabled=false and says UNSIGNED — the build gate stays useful without a certificate");
}

console.log("\n══ the signed path itself is unchanged (it was already right) ══");
{
  const sign = buildSteps.find((s) => /Authenticode-sign/.test(s.name ?? ""));
  const verify = buildSteps.find((s) => s.id === "verify");
  ok(!!sign && /\/tr \$env:TIMESTAMP_URL \/td SHA256/.test(String(sign.run)),
    "the sign step still RFC 3161-timestamps with SHA-256");
  ok(!!verify && /verify \/pa/.test(String(verify.run)),
    "the verify step still applies the default Authenticode policy (/pa) — what msiexec and SmartScreen apply in the field");
  ok(!!verify && /\$subject -ne \$env:EXPECTED_SUBJECT/.test(String(verify.run)),
    "…and refuses a valid signature from the wrong certificate");
  ok(!!verify && /TimeStamperCertificate/.test(String(verify.run)),
    "…and refuses a signature with no timestamp");
  ok(/throwaway certificate/i.test(msiSrc),
    "the header still explains why CI generates no certificate of its own — the reasoning that must survive this change");
}

console.log("\n══ the write boundary refuses an unsigned package on its own ══");
{
  ok(!!attachJob, "a job attaches the MSI to the release");
  const refusal = attachSteps.find((s) => /needs\.build-msi\.outputs\.signed/.test(JSON.stringify(s.env ?? {})));
  ok(!!refusal, "…and a step there reads the build's `signed` output");
  const r = String(refusal?.run ?? "");
  ok(/!= "true"/.test(r) && /exit 1/.test(r),
    "…and exits 1 unless it is exactly true — stated at the write, where a future edit to the build job cannot quietly reopen it");
  const refusalIdx = attachSteps.indexOf(refusal as Step);
  const uploadIdx = attachSteps.findIndex((s) => /gh release upload/.test(s.run ?? ""));
  ok(refusalIdx >= 0 && uploadIdx >= 0 && refusalIdx < uploadIdx,
    `…before the upload (refusal step ${refusalIdx}, upload step ${uploadIdx})`);
  ok(String(jobs["build-msi"]?.outputs?.signed ?? "").includes("steps.signing.outputs.enabled"),
    "the build publishes `signed` as a job output so the attach job can read it");
}

console.log("\n══ the fetch side: --from requires a checksum AND a publisher ══");
{
  ok(!/cached UNVERIFIED \(from --from\)/.test(fetchSrc.replace(/^#.*$/gm, "")),
    "the warn-and-cache path for a --from package with no sidecar is gone from the code");
  ok(/refusing to cache an unverified package/.test(fetchSrc),
    "…replaced by a refusal");
  ok(/EXSIEM_MSI_EXPECTED_SIGNER is not set, and --from supplies a package with no release behind it/.test(fetchSrc),
    "a --from package with no expected signer is refused, and the message says why the sidecar is not enough");
  ok(/SYSTEM-level scheduled task/.test(fetchSrc),
    "…naming what the package does on the endpoint, so the refusal reads as a reason rather than a rule");
  // The override exists, is a whole token, and is documented as development-only.
  ok(/DEV_OVERRIDE_TOKEN="yes-i-am-developing-exsiem"/.test(fetchSrc),
    "the escape hatch is a whole token, not a truthy flag somebody sets to 1 to make an error go away");
  ok(/\[ "\$\{EXSIEM_MSI_ALLOW_UNVERIFIED:-\}" = "\$DEV_OVERRIDE_TOKEN" \]/.test(fetchSrc),
    "…compared for equality against that token");
  ok(/development-only|for developing ExSIEM itself|local ExSIEM development/i.test(fetchSrc),
    "…and the header says it is for development, not deployment");
  // A guard that only covers --from would leave the release path as it was.
  ok(/Could not fetch \$ASSET\.sha256 — refusing to cache an unverified package/.test(fetchSrc),
    "the release-fetch path still fails closed on a missing sidecar, as it already did");
}

console.log("\n══ the server says when a cached package's publisher was never checked ══");
{
  ok(/publisherVerified/.test(serverSrc), "windowsMsiCapability reports publisherVerified");
  ok(/publisherWarning/.test(serverSrc), "…and carries a warning naming the remedy when it is false");
  ok(/EXSIEM_MSI_EXPECTED_SIGNER/.test(serverSrc),
    "…keyed on the setting that actually decides it at fetch time");
  ok(/proves the bytes are intact, not who produced them|authenticates nobody|not who made them/i.test(serverSrc),
    "…and the source says why a SHA-256 sidecar is not publisher authentication");
  // Honest about what it is NOT: the server does not re-verify Authenticode.
  ok(/not a re-verification|cannot verify Authenticode itself/i.test(serverSrc),
    "…and says plainly that this reports configuration, not a signature the server checked itself");
}

console.log("\n══ the operator can find every setting this now requires ══");
{
  const config = readFileSync(join(ROOT, "docs", "CONFIGURATION.md"), "utf8");
  for (const name of ["EXSIEM_MSI_EXPECTED_SIGNER", "EXSIEM_MSI_ALLOW_UNVERIFIED"]) {
    ok(config.includes(name), `docs/CONFIGURATION.md has an entry for ${name}`);
  }
  ok(/MSI_SIGNING_PFX_BASE64/.test(config) && /MSI_SIGNING_SUBJECT/.test(config),
    "…and names the CI-side secrets and variable a release now requires");
}

console.log(`\n  MSI trust enforcement: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ An unsigned privileged MSI cannot reach a release, and an unauthenticated one cannot reach a server's cache.");
