/**
 * The secret-scanning / SAST workflow is wired the way it claims to be.
 *
 * .github/workflows/security-scan.yml runs gitleaks over the whole history
 * and semgrep's ERROR-severity rules on every push and pull request. A SIEM
 * ships secret-shaped content on purpose (detection corpora, honeytokens),
 * so .gitleaks.toml allowlists those paths and .gitleaksignore pins, by
 * exact fingerprint, the reviewed placeholder values the history already
 * holds. Two ways that setup can rot without anyone noticing:
 *
 *  - an allowlisted path that no longer exists (or a widened regex) turns
 *    the allowlist into a wildcard;
 *  - a hand-edited .gitleaksignore line that is not a fingerprint is
 *    silently ignored by gitleaks, so the finding it meant to pin fails CI —
 *    or, worse, someone "fixes" that by widening the allowlist.
 *
 * Source invariants always run. When a gitleaks binary is on PATH (the
 * security-scan job installs one; CI's test lanes do not), a planted fake
 * key in a temp directory must still be detected under the repo's own
 * config — proof the allowlist does not swallow everything.
 *
 * Run: npx tsx tests/security-scan-workflow.test.ts
 */
import { readFileSync, existsSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const wfText = readFileSync(join(ROOT, ".github/workflows/security-scan.yml"), "utf8");
const wf: any = loadYaml(wfText);
const toml = readFileSync(join(ROOT, ".gitleaks.toml"), "utf8");
const ignore = readFileSync(join(ROOT, ".gitleaksignore"), "utf8").split("\n").filter((l) => l.trim() && !l.startsWith("#"));

console.log("\n=== the workflow ===");
ok(wf.permissions?.contents === "read" && Object.keys(wf.permissions).length === 1, "permissions: contents: read, nothing more");
ok("push" in wf.on && "pull_request" in wf.on, "runs on push and pull_request");
const jobs = wf.jobs ?? {};
ok("gitleaks" in jobs && "semgrep" in jobs, "a gitleaks job and a semgrep job");
for (const [name, job] of Object.entries<any>(jobs)) {
  ok(typeof job["timeout-minutes"] === "number", `${name}: has a timeout`);
}
const gl = (jobs.gitleaks?.steps ?? []).map((s: any) => s.run ?? s.uses ?? "").join("\n");
ok(/fetch-depth:\s*0/.test(wfText), "gitleaks checks out the whole history (fetch-depth: 0) — a removed secret is still in every clone");
const ver = /GITLEAKS_VERSION=(\d+\.\d+\.\d+)/.exec(gl)?.[1];
const sha = /GITLEAKS_SHA256=([0-9a-f]{64})/.exec(gl)?.[1];
ok(!!ver && !!sha, `the gitleaks release is pinned by version (${ver ?? "?"}) and sha256`);
ok(/sha256sum -c -/.test(gl), "…and the download is checksum-verified before it runs");
ok(/gitleaks git .*--config \.gitleaks\.toml/.test(gl), "the scan is `gitleaks git` with the repo's config");
ok(/--exit-code 1/.test(gl), "…and a finding fails the job");
ok(!/uses:\s*docker:\/\//.test(wfText) && !/gitleaks\/gitleaks-action/.test(wfText), "no third-party action or docker:// image stands between the repo and the scanner");
const sg = (jobs.semgrep?.steps ?? []).map((s: any) => s.run ?? "").join("\n");
ok(/semgrep==\d+\.\d+\.\d+/.test(sg), "semgrep is version-pinned");
ok(/--severity ERROR/.test(sg) && /--error/.test(sg), "semgrep fails the job on ERROR-severity findings only");
ok(/--exclude agent\/exsiem-decoy\.js/.test(sg) && /--exclude server\/deceptionEngine\.ts/.test(sg),
  "the two honeytoken files are excluded from semgrep for the same reason .gitleaks.toml allowlists them");

console.log("\n=== .gitleaks.toml: every allowlisted path still exists ===");
const paths = [...toml.matchAll(/'''([^']+)'''/g)].map((m) => m[1]);
ok(paths.length >= 4, `${paths.length} allowlisted path patterns`);
for (const p of paths) {
  // A prefix pattern names a directory; an anchored file pattern names a file.
  const literal = p.replace(/^\^/, "").replace(/\$$/, "").replace(/\\\./g, ".").replace(/^\(\^\|\/\)/, "");
  const target = literal.endsWith("/") ? literal.slice(0, -1) : literal;
  ok(existsSync(join(ROOT, target)), `allowlisted path ${p} exists on disk (${target})`);
}
ok(/useDefault = true/.test(toml), "the default ruleset is extended, not replaced");
ok(!/regexes\s*=/.test(toml), "no regex allowlist — reviewed placeholders are pinned by fingerprint instead");

console.log("\n=== .gitleaksignore: every line is a fingerprint ===");
ok(ignore.length > 0, `${ignore.length} pinned fingerprints`);
const bad = ignore.filter((l) => !/^[0-9a-f]{40}:[^:\s]+:[a-z0-9-]+:\d+$/.test(l.trim()));
ok(bad.length === 0, bad.length === 0 ? "each is commit:file:rule:line" : `not fingerprints (gitleaks would ignore them): ${bad.slice(0, 3).join(", ")}`);
const inAllowlistedPath = ignore.filter((l) => /:tests\/|:agent\/exsiem-decoy\.js:|:server\/deceptionEngine\.ts:/.test(l));
ok(inAllowlistedPath.length === 0, "none pins a path the config already allowlists (that would be dead weight hiding a drifted allowlist)");

console.log("\n=== behaviour: the config still detects a planted secret (when gitleaks is on PATH) ===");
const bin = spawnSync("sh", ["-c", "command -v gitleaks"], { encoding: "utf8" }).stdout.trim();
if (!bin) {
  console.log("  ⏭  gitleaks not on PATH — the security-scan job installs it; skipped here");
} else {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-gl-"));
  try {
    writeFileSync(join(dir, "config.js"), 'const aws = { id: "AKIAZZZZZZZZZZZZZZZZ", secret: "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" };\n');
    const r = spawnSync(bin, ["dir", "--no-banner", "--config", join(ROOT, ".gitleaks.toml"), "--exit-code", "7", dir], { encoding: "utf8" });
    ok(r.status === 7, `a planted AWS key pair in an ordinary file is detected under the repo's config (exit ${r.status})`);
    writeFileSync(join(dir, "clean.js"), 'const greeting = "hello";\n');
    rmSync(join(dir, "config.js"));
    const clean = spawnSync(bin, ["dir", "--no-banner", "--config", join(ROOT, ".gitleaks.toml"), "--exit-code", "7", dir], { encoding: "utf8" });
    ok(clean.status === 0, `…and a file with nothing secret-shaped passes (exit ${clean.status})`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("✅ security-scan: pinned scanners, an allowlist that still points at real files, fingerprints that gitleaks will honour.");
