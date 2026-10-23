/**
 * The Agents page must be able to say what the agent DOES and what it SENDS
 * BACK — and every word of it must be backed by shipped code.
 *
 * Before this, the page could hand you an installer and a dialog full of
 * `enableWhodata` checkboxes, and that was the entire answer to "what will this
 * put on my production host". Worse, the OS — the single most consequential
 * choice in the flow — was hard-coded to `"windows"` on every path into the
 * install dialog and reset back to `"windows"` whenever it closed, so a Mac or
 * Linux admin who didn't spot the buried dropdown downloaded a PowerShell
 * script.
 *
 * A capability list is marketing unless something ties it to reality, so this
 * test ties it to reality in three directions:
 *
 *   1. FORWARD  — every advertised capability names a module that exists in
 *                 agent/. You cannot promise a feature that isn't shipped.
 *   2. BACKWARD — every `enable*` toggle in the Configure dialog's AgentConfig
 *                 is described by some capability. You cannot ship a toggle the
 *                 operator has no explanation for.
 *   3. SIDEWAYS — every OS a capability claims is an OS the installer actually
 *                 builds for, and the per-OS split is asserted where it matters
 *                 (registry integrity is Windows-only; who-data attribution
 *                 needs Linux auditd).
 *
 * Plus `detectAgentOs()`, which replaced the coin-flip default: it must be
 * right on real user-agent strings and, crucially, return null rather than
 * guess when it cannot tell — a wrong guess is worse than an honest question.
 *
 * Pure/static: no browser, no DB. Runs in the unit job.
 * Usage: npx tsx tests/agent-capabilities.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { existsSync, readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

// Reverting the fix deletes shared/agentCapabilities.ts outright and strips
// detectAgentOs from shared/agentInstallers.ts. Import both defensively and
// shim the OLD behaviour (no capability data; the hard-coded "windows"
// default), so a revert reports WHICH guarantee broke instead of dying on a
// module-not-found before a single assertion runs.
let _caps: any = {};
try { _caps = await import("../shared/agentCapabilities"); } catch { _caps = {}; }
const AGENT_CAPABILITIES: any[] = _caps.AGENT_CAPABILITIES ?? [];
const CAPABILITY_GROUPS: readonly string[] = _caps.CAPABILITY_GROUPS ?? [];
const capabilitiesForOs: (os: string) => any[] = _caps.capabilitiesForOs ?? (() => []);
const capabilitiesUnavailableOn: (os: string) => any[] = _caps.capabilitiesUnavailableOn ?? (() => []);
const defaultOnCountForOs: (os: string) => number = _caps.defaultOnCountForOs ?? (() => 0);
const normalizeCapabilityOs: (os: string) => string = _caps.normalizeCapabilityOs ?? ((os: string) => os);

const _inst: any = await import("../shared/agentInstallers");
const AGENT_INSTALLER_OPTIONS: any[] = _inst.AGENT_INSTALLER_OPTIONS;
const detectAgentOs: (ua: string | null | undefined) => string | null =
  _inst.detectAgentOs ?? (() => "windows");   // the old blind default
const capabilityOsFor: (os: string) => string = _inst.capabilityOsFor ?? ((os: string) => os);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const INSTALLER_OSES = AGENT_INSTALLER_OPTIONS.map((o) => o.os);

console.log("\n=== the capability table exists and is well-formed ===");
{
  ok(AGENT_CAPABILITIES.length >= 25,
    `the agent advertises a real capability set (${AGENT_CAPABILITIES.length} capabilities)`);

  const ids = AGENT_CAPABILITIES.map((c) => c.id);
  ok(new Set(ids).size === ids.length, "every capability id is unique");

  const badGroup = AGENT_CAPABILITIES.filter((c) => !CAPABILITY_GROUPS.includes(c.group));
  ok(badGroup.length === 0, `every capability sits in a declared group${badGroup.length ? ` (bad: ${badGroup.map((c) => c.id)})` : ""}`);

  // "what" and "sends" are the whole point. An empty or placeholder string here
  // is the failure this file exists to prevent.
  const thin = AGENT_CAPABILITIES.filter((c) => !c.what || c.what.length < 20 || !c.sends || c.sends.length < 15);
  ok(thin.length === 0, `every capability states what it watches AND what it sends${thin.length ? ` (thin: ${thin.map((c) => c.id)})` : ""}`);

  const noOs = AGENT_CAPABILITIES.filter((c) => !Array.isArray(c.os) || c.os.length === 0);
  ok(noOs.length === 0, "every capability names at least one OS it runs on");
}

console.log("\n=== FORWARD: every advertised capability is backed by a shipped module ===");
{
  const missing = AGENT_CAPABILITIES
    .filter((c) => !existsSync(join(ROOT, "agent", c.module)))
    .map((c) => `${c.id} → agent/${c.module}`);
  ok(missing.length === 0,
    `every capability's module exists in agent/${missing.length ? ` (missing: ${missing.join(", ")})` : ""}`);
}

console.log("\n=== BACKWARD: every Configure toggle is explained by a capability ===");
{
  // The AgentConfig interface in the page is the contract the Configure dialog
  // writes. Anything togglable there must be describable here, or the operator
  // is flipping a switch the product refuses to explain.
  const page = readFileSync(join(ROOT, "client", "src", "pages", "agents.tsx"), "utf8");
  const iface = page.slice(page.indexOf("interface AgentConfig"), page.indexOf("interface AgentGroup"));
  const enableKeys = Array.from(iface.matchAll(/^\s*(enable[A-Za-z]+)\??:/gm)).map((m) => m[1]);
  ok(enableKeys.length >= 10, `AgentConfig declares the expected toggles (${enableKeys.length} found)`);

  const described = new Set(AGENT_CAPABILITIES.map((c) => c.configKey).filter(Boolean));
  const undescribed = enableKeys.filter((k) => !described.has(k));
  ok(undescribed.length === 0,
    `every enable* toggle has a capability describing it${undescribed.length ? ` (orphaned: ${undescribed.join(", ")})` : ""}`);

  // …and the reverse: a configKey that no longer exists in AgentConfig would
  // make the matrix describe a switch that isn't there any more.
  const stale = AGENT_CAPABILITIES
    .filter((c) => c.configKey && !new RegExp(`^\\s*${c.configKey}\\??:`, "m").test(iface))
    .map((c) => `${c.id} → ${c.configKey}`);
  ok(stale.length === 0,
    `every configKey still exists in AgentConfig${stale.length ? ` (stale: ${stale.join(", ")})` : ""}`);
}

console.log("\n=== SIDEWAYS: OS claims match the installers we actually build ===");
{
  const bogus = AGENT_CAPABILITIES
    .flatMap((c) => c.os.map((o: string) => ({ id: c.id, o })))
    .filter(({ o }) => !INSTALLER_OSES.includes(o));
  ok(bogus.length === 0,
    `no capability claims an OS with no installer${bogus.length ? ` (${bogus.map((b) => `${b.id}:${b.o}`)})` : ""}`);

  // Per-OS accuracy where getting it wrong would actively mislead.
  const winOnly = AGENT_CAPABILITIES.find((c) => c.id === "regfim");
  ok(!!winOnly && winOnly.os.length === 1 && winOnly.os[0] === "windows",
    "registry integrity is Windows-only — there is no registry to watch elsewhere");

  const whodata = AGENT_CAPABILITIES.find((c) => c.id === "whodata");
  ok(!!whodata && !whodata.os.includes("windows") && !whodata.os.includes("macos"),
    "who-data FIM attribution is not claimed where there is no Linux auditd to join against");

  const container = AGENT_CAPABILITIES.find((c) => c.id === "container");
  ok(!!container && container.os.includes("docker"),
    "container runtime visibility is claimed on the Docker deployment");

  // Every OS we ship an installer for must have a usable agent, not a stub.
  //
  // This is a LOOP over the shipped options for a reason: it is what caught the
  // MSI split. Adding "windows-ps1" to the dropdown gave the lookups a key that
  // was an installer variant rather than an agent OS, and `c.os.includes()`
  // answered false for every capability — so the page would have offered a
  // Windows package described as having no features at all. A check written
  // against a fixed list of five would have stayed green through that.
  for (const os of INSTALLER_OSES) {
    const n = capabilitiesForOs(os).length;
    const on = defaultOnCountForOs(os);
    ok(n >= 20 && on >= 10, `${os}: ${n} capabilities available, ${on} on by default`);
  }

  // Packaging is not platform: the two Windows packages install the same agent
  // on the same OS, so they must describe the same thing.
  {
    const msi = capabilitiesForOs("windows").map((c) => c.id).join(",");
    const ps1 = capabilitiesForOs("windows-ps1").map((c) => c.id).join(",");
    ok(msi === ps1 && msi.length > 0,
      "the MSI and the PowerShell script advertise the SAME capabilities — they are two packages for one agent on one OS");
    ok(defaultOnCountForOs("windows") === defaultOnCountForOs("windows-ps1"),
      "…and the same default-on count, which is the number the install dialog prints");
  }

  // One definition of the variant→OS map. The page calls capabilityOsFor();
  // the table normalises internally. Two copies of the same rule beside each
  // other is how they come to disagree when the next variant is added.
  for (const os of INSTALLER_OSES) {
    ok(capabilityOsFor(os) === normalizeCapabilityOs(os),
      `${os}: capabilityOsFor and normalizeCapabilityOs agree (${capabilityOsFor(os)})`);
  }
}

console.log("\n=== available + unavailable partition the table exactly ===");
{
  // If these two sets overlapped or left a gap, the matrix would either
  // double-count a capability or silently drop one — and a silently dropped
  // capability is exactly the thing an operator would never know to ask about.
  for (const os of INSTALLER_OSES) {
    const avail = capabilitiesForOs(os).map((c) => c.id);
    const unavail = capabilitiesUnavailableOn(os).map((c) => c.id);
    const union = new Set([...avail, ...unavail]);
    const overlap = avail.filter((id) => unavail.includes(id));
    ok(union.size === AGENT_CAPABILITIES.length && overlap.length === 0,
      `${os}: available (${avail.length}) + unavailable (${unavail.length}) covers all ${AGENT_CAPABILITIES.length}, no overlap`);
  }

  // Grouped in display order, so the UI does not have to sort and cannot
  // disagree with the data about ordering.
  const groups = capabilitiesForOs("linux").map((c) => c.group);
  const firstIndex = groups.map((g) => CAPABILITY_GROUPS.indexOf(g));
  ok(firstIndex.every((v, i) => i === 0 || v >= firstIndex[i - 1]),
    "capabilitiesForOs returns groups in declared display order");
}

console.log("\n=== detectAgentOs replaces the hard-coded 'windows' coin-flip ===");
{
  const UAS: Array<[string, string | null]> = [
    // Each platform's LEAD installer — the double-click one (the .exe, the
    // .pkg), as the catalogue lists it first.
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36", "windows-exe"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15", "macos-pkg"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120 Safari/537.36", "macos-pkg"],
    ["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36", "linux"],
    ["Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "linux"],
  ];
  for (const [ua, expected] of UAS) {
    ok(detectAgentOs(ua) === expected, `${expected}: ${ua.slice(0, 46)}…`);
  }

  // The important half: refuse to guess. Android and ChromeOS both carry
  // "Linux" in the UA and neither has an installer; iOS carries "Mac OS X".
  ok(detectAgentOs("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/120 Mobile") === null,
    "Android is NOT mapped onto the Linux installer just because its UA says Linux");
  ok(detectAgentOs("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 Chrome/120") === null,
    "…nor is ChromeOS");
  ok(detectAgentOs("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15") === null,
    "…nor is an iPhone mapped onto macOS despite 'Mac OS X' in its UA");
  ok(detectAgentOs("") === null && detectAgentOs(null) === null && detectAgentOs(undefined) === null,
    "an absent user-agent asks rather than guesses");

  // Whatever it returns must be downloadable.
  for (const [ua] of UAS) {
    const os = detectAgentOs(ua);
    ok(os !== null && INSTALLER_OSES.includes(os), `${os} is an OS the installer actually builds`);
  }
}

console.log("\n=== the page picks the OS up front, and never silently for you ===");
{
  const page = readFileSync(join(ROOT, "client", "src", "pages", "agents.tsx"), "utf8");
  // Strip comments — this file explains the removed default at length and
  // matching that prose would be a false positive.
  const code = page.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

  ok(!/setInstallOs\(\s*["']windows["']\s*\)/.test(code),
    "nothing forces the OS back to 'windows' — the old default is gone from every path");
  ok(/detectAgentOs\(/.test(code),
    "the initial OS comes from the browser, not a constant");
  ok(!/INSTALLER_OPTIONS\.find\(\(o\) => o\.os === installOs\) \?\? INSTALLER_OPTIONS\[0\]/.test(code),
    "…and an unset OS no longer silently resolves to the first installer in the list");

  ok(/data-testid="select-deploy-os"/.test(code),
    "the OS dropdown is on the page itself, before you click Download");
  ok(/data-testid="select-install-os"/.test(code) && /button-install-os-/.test(code),
    "…and the install dialog offers both a dropdown and a one-click OS picker");
  ok(/disabled=\{quickDeployMutation\.isPending \|\| !installOs\}/.test(code),
    "Download is disabled until an OS is chosen, rather than downloading the wrong one");

  ok(/<AgentCapabilityMatrix os=/.test(code) && /data-testid="button-view-capabilities"/.test(code),
    "the capability matrix is reachable from the page without creating an agent first");
}

console.log("\n=== the matrix renders from the shared table, not a copy ===");
{
  // Reverting deletes the component; read it defensively so the revert reports
  // "the matrix is gone" rather than throwing ENOENT before it can say so.
  const compPath = join(ROOT, "client", "src", "components", "AgentCapabilityMatrix.tsx");
  ok(existsSync(compPath), "the capability matrix component exists");
  const comp = existsSync(compPath) ? readFileSync(compPath, "utf8") : "";
  ok(/@shared\/agentCapabilities/.test(comp),
    "the component imports the shared capability table");
  ok(/capabilitiesUnavailableOn/.test(comp),
    "…and renders per-OS gaps as explicitly unavailable rather than hiding them");
  ok(/Sends back:/.test(comp),
    "…and shows what each capability sends back, which is the question being asked");

  // A hard-coded capability label in the component would be a second source of
  // truth that could drift from the agent. There must not be one.
  const hardcoded = AGENT_CAPABILITIES.filter((c) => comp.includes(`"${c.label}"`)).map((c) => c.label);
  ok(hardcoded.length === 0,
    `no capability label is duplicated into the component${hardcoded.length ? ` (${hardcoded.join(", ")})` : ""}`);
}

// ── What the page tells an operator to install FIRST ─────────────────────────
//
// Nothing checked the blurbs, so one of them went stale in the direction that
// costs coverage: the macOS option said "Requires Homebrew Node" long after the
// installer had gained the same private-Node download the Linux and PowerShell
// ones have. A stated prerequisite an operator cannot meet on a managed fleet
// does not produce a support ticket — it produces a platform nobody enrols.
//
// The check is on the SCRIPT, not on the wording: an option may only claim a
// prerequisite the generated installer actually still has.
{
  console.log("\n=== an installer's stated prerequisites match what it does ===");
  const { generateInstaller } = await import("../server/agentInstaller");

  // The three script installers all provision Node themselves. If that ever
  // stops being true, the "no prerequisites" claims below become false and this
  // fails first.
  for (const os of ["linux", "macos", "windows-ps1"] as const) {
    const body = generateInstaller(os, { agentName: "a", apiKey: "exs_k", baseUrl: "https://s.example.com" }, []).body.toString("utf8");
    ok(/nodejs\.org/.test(body) && /SHASUMS256\.txt/.test(body),
      `the ${os} installer downloads and verifies its own Node runtime`);

    const opt = AGENT_INSTALLER_OPTIONS.find((o) => o.os === os);
    ok(!!opt, `${os} is offered on the Agents page`);
    const blurb = String(opt?.blurb ?? "");
    ok(!/requires?\s+(homebrew|node|npm)/i.test(blurb),
      `…so the ${os} option does not tell the operator to install one first (got: "${blurb}")`);
  }

  // The .deb pulls Node via apt and Docker bundles it, so neither may claim a
  // manual prerequisite either.
  for (const os of ["debian", "docker", "windows-exe"] as const) {
    const blurb = String(AGENT_INSTALLER_OPTIONS.find((o) => o.os === os)?.blurb ?? "");
    ok(!/requires?\s+(homebrew|node|npm)/i.test(blurb),
      `the ${os} option claims no manual runtime prerequisite (got: "${blurb}")`);
  }

  // Every option must actually say something. An empty blurb is a silent
  // platform in a dropdown of platforms.
  for (const o of AGENT_INSTALLER_OPTIONS) {
    ok(String(o.blurb ?? "").trim().length > 20, `${o.os} has a blurb worth reading`);
    ok(String(o.installCmd ?? "").trim().length > 0, `${o.os} says what to run`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);
