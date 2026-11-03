/**
 * Every generated installer artifact must deliver every file in the manifest.
 *
 * The 2.821.0 review asked for this by name: "Generate all five installer
 * formats and inspect their contents." It is the third leg of the packaging
 * gate, and each leg catches something the others cannot:
 *
 *   • agent-runtime-closure    — is the MANIFEST right? (static, vs the source)
 *   • agent-installed-startup  — does an agent built from the manifest RUN?
 *   • this file                — does each ARTIFACT actually deliver the manifest?
 *
 * The third is not implied by the first two. The script installers (Linux,
 * macOS, Windows PowerShell) do not embed the agent: they download it, from a
 * file list baked into the script at generation time. That list is generated
 * separately from the payload the Debian package carries. A format could
 * therefore ship a correct manifest and still fetch the wrong set — an error
 * the closure test cannot see, because it never looks at an artifact, and the
 * startup test cannot see, because it builds its directory from the manifest
 * rather than from a generated installer.
 *
 * The sixth variant, the Windows MSI ("windows"), is NOT generated from source:
 * it is a CI-built binary the server caches and customises per download
 * (server/agentMsi.ts). Its payload is inspected by tests/agent-msi-bake.test.ts
 * against a fixture package. What THIS file pins for it is the failure mode:
 * with no cached package the generator must throw the typed
 * MsiUnavailableError — which the route turns into a PowerShell fallback under
 * the .ps1's own name plus a header the UI surfaces — and never hand back a
 * script body under an .msi filename, which would be the silent version of
 * the same failure.
 *
 * Run:
 *   npx tsx tests/agent-installer-artifacts.test.ts
 */
import { execFileSync } from "child_process";
import { mkdtempSync, writeFileSync, rmSync, readFileSync, existsSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { generateInstaller, installerFilename, MsiUnavailableError, RUNTIME_JS, INSTALLED_JS, RUNTIME_POLICY, RUNTIME_POLICY_WINDOWS, RUNTIME_POLICIES, runtimePolicyFor, type InstallerOs } from "../server/agentInstaller";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const AGENT_SRC = join(here, "..", "agent");

// Mirror what server/routes.ts actually hands generateInstaller for the .deb:
// the JS manifest PLUS the policy manifest. Building this from RUNTIME_JS alone
// would make the package assertions below self-consistent by construction — the
// .deb would be missing the policies because the fixture never supplied them,
// not because the product omits them. The pin further down keeps the two lists
// in step.
const runtimeFiles = [...INSTALLED_JS, ...RUNTIME_POLICIES].map((name) => {
  const p = join(AGENT_SRC, name);
  if (!existsSync(p)) throw new Error(`manifest lists ${name} but agent/${name} is missing`);
  return { name, content: readFileSync(p) };
});

const OPTS = { agentName: "artifact-probe", apiKey: "exs_testonlykey_notasecret", baseUrl: "https://siem.test" };
// The five variants built from source. "windows" (the MSI) is covered below.
const FORMATS: InstallerOs[] = ["linux", "macos", "windows-ps1", "docker", "debian"];

// ── Every source-built format generates ─────────────────────────────────────
const artifacts = new Map<InstallerOs, { filename: string; body: Buffer }>();
for (const os of FORMATS) {
  let built: { filename: string; body: Buffer } | null = null;
  try {
    const g = generateInstaller(os, OPTS, runtimeFiles as any);
    built = { filename: g.filename, body: g.body };
  } catch (e: any) {
    ok(false, `${os} installer generates without throwing — got: ${e?.message ?? String(e)}`);
  }
  if (built) {
    artifacts.set(os, built);
    ok(built.body.length > 0, `${os}: generated ${built.filename} (${built.body.length} bytes)`);
  }
}
ok(artifacts.size === FORMATS.length, `all ${FORMATS.length} source-built installer formats generate — a format that throws at generation is a format nobody can download`);

// ── The MSI without a cached package: a TYPED refusal, never a substitute ───
// This runs with no agent-dist cache (CI has none; a developer who has run
// tools/fetch-agent-msi.sh is redirected at an empty directory for the probe).
// The route relies on the error's CLASS to decide it may fall back to the .ps1
// under the .ps1's own filename — a plain Error would be re-thrown as a 500,
// and a returned body would be a script saved as ExSIEMAgent.msi.
{
  const empty = mkdtempSync(join(tmpdir(), "exsiem-no-msi-"));
  const prior = process.env.EXSIEM_AGENT_DIST_DIR;
  process.env.EXSIEM_AGENT_DIST_DIR = empty;
  try {
    let threw: unknown = null; let built: { filename: string; body: Buffer } | null = null;
    try { built = generateInstaller("windows", OPTS, runtimeFiles as any); } catch (e) { threw = e; }
    ok(built === null, `windows (MSI) with no cached package returns nothing — got ${built ? `${built.filename} (${built.body.length} bytes)` : "no body"}`);
    ok(threw instanceof MsiUnavailableError,
      `windows (MSI) with no cached package throws MsiUnavailableError (the class the route falls back on) — got ${threw instanceof Error ? threw.constructor.name : String(threw)}`);
    const msg = threw instanceof Error ? threw.message : "";
    ok(/fetch-agent-msi\.sh/.test(msg) && /EXSIEM_AGENT_DIST_DIR/.test(msg),
      `the refusal names the remedy (tools/fetch-agent-msi.sh / EXSIEM_AGENT_DIST_DIR) — got: ${msg}`);
    ok(installerFilename("windows") === "ExSIEMAgent.msi" && installerFilename("windows-ps1").endsWith(".ps1"),
      "the MSI and the PowerShell script have distinct filenames, so a fallback can never arrive under the .msi name");
  } finally {
    if (prior === undefined) delete process.env.EXSIEM_AGENT_DIST_DIR; else process.env.EXSIEM_AGENT_DIST_DIR = prior;
    rmSync(empty, { recursive: true, force: true });
  }
}

// ── The policy chooser is keyed on the HOST, not the packaging format ───────
// Both Windows variants land on a Windows host. When "windows-ps1" was split
// out of "windows", a chooser comparing the format name handed the script the
// Linux baseline again — the same defect the per-OS policies were added to fix.
ok(runtimePolicyFor("windows") === RUNTIME_POLICY_WINDOWS,
  "runtimePolicyFor(windows) is the Windows baseline");
ok(runtimePolicyFor("windows-ps1") === RUNTIME_POLICY_WINDOWS,
  "runtimePolicyFor(windows-ps1) is the Windows baseline — the PowerShell script installs on the same host as the MSI");
ok(runtimePolicyFor("linux") === RUNTIME_POLICY && runtimePolicyFor("macos") === RUNTIME_POLICY && runtimePolicyFor("docker") === RUNTIME_POLICY && runtimePolicyFor("debian") === RUNTIME_POLICY,
  "every POSIX target gets the Linux baseline");

// ── Script installers: the download list must name every manifest file ──────
// These fetch the runtime from the server rather than embedding it, so the
// assertion is that the script *asks for* everything. A file absent from the
// script's loop is a file that never lands on the endpoint.
//
// BE HONEST ABOUT WHAT THIS PROVES. The download list is generated by iterating
// RUNTIME_JS, so this check is self-consistent by construction — exactly the
// tautology that let the original defect ship. Verified: with the broken 30-file
// manifest these assertions still pass. They are kept because they catch a
// DIFFERENT failure (a format whose loop drifts from the manifest, e.g. a
// hardcoded subset or a truncated template), and the manifest itself is checked
// against the source by tests/agent-runtime-closure.test.ts. The deb payload
// checks below are the ones that bite on a short manifest, because the deb
// carries real file contents rather than a list it generated from the same
// source as the expectation.
for (const os of ["linux", "macos", "windows-ps1"] as const) {
  const art = artifacts.get(os);
  if (!art) continue;
  const text = art.body.toString("utf8");
  const absent = RUNTIME_JS.filter((f) => !text.includes(f));
  ok(absent.length === 0,
    `${os}: the generated script requests every file in the manifest — missing from the download list: ${absent.join(", ") || "none"}`);
}

// ── Every target must provision the SCA policy, not just most of them ───────
//
// Docker used to create /app/sca-policies and then never fill it, while linux,
// macos and windows fetched RUNTIME_POLICY and the .deb shipped it inside the
// package. Enabling SCA therefore worked on four targets out of five and, on
// Docker alone, logged "[sca] Policy file not found" and assessed nothing.
//
// A per-target loop is what catches this: checking "the installers fetch the
// policy" against any single format would have passed throughout, because four
// of them always did. The .deb is covered separately below by unpacking it,
// which is stronger than a substring search over compressed bytes.
//
// The policy is now PER-OS, and this assertion used to require every target to
// fetch RUNTIME_POLICY — the LINUX baseline. Windows satisfied it by literally
// downloading a policy whose every rule reads /etc or shells out to `stat`, so
// the check that was meant to prove SCA works on every platform was the thing
// pinning it broken on one. It asks for the policy written for the target now,
// and additionally that no installer carries the other OS's.
for (const os of ["linux", "macos", "windows-ps1", "docker"] as const) {
  const art = artifacts.get(os);
  if (!art) continue;
  const text = art.body.toString("utf8");
  const expected = runtimePolicyFor(os);
  ok(text.includes(expected),
    `${os}: provisions the SCA policy written for it (${expected}) — an installer that creates sca-policies/ and leaves it empty makes configuration assessment a no-op on that platform alone`);
  const wrong = RUNTIME_POLICIES.filter((pol) => pol !== expected);
  for (const w of wrong) {
    ok(!text.includes(w),
      `${os}: does NOT provision ${w} — a policy aimed at another OS can only produce checks that cannot be evaluated`);
  }
}

// ── Debian package: unpack it and read the payload ──────────────────────────
// The .deb embeds the runtime, so this is a real content inspection rather than
// a substring search over compressed bytes, which would pass on anything.
const deb = artifacts.get("debian");
if (deb) {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-deb-"));
  try {
    const debPath = join(dir, "agent.deb");
    writeFileSync(debPath, deb.body);

    let entries: string[] = [];
    try {
      execFileSync("ar", ["x", debPath], { cwd: dir, stdio: "ignore" });
      const dataTar = ["data.tar.gz", "data.tar.xz", "data.tar.zst", "data.tar"]
        .map((n) => join(dir, n)).find((p) => existsSync(p));
      ok(!!dataTar, "debian: the package contains a data archive");
      if (dataTar) {
        entries = execFileSync("tar", ["tf", dataTar], { encoding: "utf8" }).split("\n").filter(Boolean);
      }
    } catch (e: any) {
      // `ar`/`tar` missing is an environment gap, not a product failure, and
      // must not be reported as a passing content check.
      ok(false, `debian: could not unpack the package to inspect it (${e?.message ?? String(e)}) — this check needs 'ar' and 'tar'`);
    }

    if (entries.length) {
      const basenames = new Set(entries.map((e) => e.split("/").pop() ?? ""));
      const absent = RUNTIME_JS.filter((f) => !basenames.has(f));
      ok(absent.length === 0,
        `debian: the unpacked payload contains every manifest file — missing: ${absent.join(", ") || "none"}`);
      ok(entries.some((e) => e.includes("exsiem-agent.js")),
        "debian: the payload includes the agent entry point");

      // The three that were omitted, named individually so a regression is
      // unambiguous in the failure output.
      for (const f of ["exsiem-aiclient.js", "exsiem-multiline.js", "exsiem-otlp.js"]) {
        ok(basenames.has(f),
          `debian: ${f} is in the package — its absence is what stopped every installed agent from starting`);
      }

      // The .deb is the one target that SHIPS the policies rather than fetching
      // them, so it must carry every one. A Debian host runs the Linux baseline,
      // but shipping the whole set keeps the package a complete mirror of the
      // manifest — the property that stops a new policy being added to the
      // download list and silently omitted from the package.
      for (const pol of RUNTIME_POLICIES) {
        const base = pol.split("/").pop() ?? pol;
        ok(basenames.has(base),
          `debian: the package ships ${base} — the .deb fetches nothing at install time, so a policy missing here is a policy the host never gets`);
      }
    }
    // postinst failure semantics (the `|| true` / unconditional `exit 0`
    // defect) are covered by tests/deb-postinst-failure-semantics.test.ts,
    // which extracts the script from this same package and executes it against
    // scripted systemctl outcomes.
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ── The .deb fixture above must match what the server really sends ──────────
// generateInstaller only embeds what its caller hands it, so the package checks
// are only meaningful if routes.ts supplies the same list this fixture does.
{
  const routesSrc = readRouteSource();
  ok(/const names = \[\.\.\.INSTALLED_JS, \.\.\.RUNTIME_POLICIES\]/.test(routesSrc),
    "routes.ts builds the .deb payload from INSTALLED_JS (the bootstrap + RUNTIME_JS) + RUNTIME_POLICIES — the same list this test embeds, so the package assertions reflect the product rather than the fixture");
}

// ── Docker compose: it must reference an image/build that carries the agent ──
const compose = artifacts.get("docker");
if (compose) {
  const text = compose.body.toString("utf8");
  ok(/exsiem/i.test(text) && /EXSIEM_URL|EXSIEM_API_KEY/.test(text),
    "docker: the compose file wires the agent to a manager URL and key rather than shipping an unconfigured container");
}

// ── No artifact leaks the API key into a world-readable comment banner ───────
// The key is a real credential; it belongs in the config the installer writes,
// not in a banner. This is cheap to assert and easy to regress.
for (const [os, art] of artifacts) {
  const text = art.body.toString("utf8");
  const inBanner = text.split("\n").some((l) => /^\s*(#|\/\/|REM|::)/.test(l) && l.includes(OPTS.apiKey));
  ok(!inBanner, `${os}: the API key is not printed in a comment banner`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
