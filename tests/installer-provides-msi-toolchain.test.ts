/**
 * A server that upgrades must end up ABLE to hand out the Windows MSI.
 *
 * Three things have to be true on the host for the Agents page to serve
 * ExSIEMAgent.msi instead of falling back to the PowerShell script:
 *
 *   1. the generic package is cached          (tools/fetch-agent-msi.sh)
 *   2. msitools is installed                  (server/agentMsi.ts bakes with it)
 *   3. both are true after an UPGRADE, not just a fresh install
 *
 * (1) and (2) were wired into install.sh and only (1) into exsiem-update, which
 * is the path every existing server takes. An install created before msitools
 * joined the base tools therefore upgraded into a state where it had the
 * package and could not customise it — and the page's honest fallback ("msitools
 * is not installed") reads to an operator as "the MSI feature does not work"
 * rather than "one 200 KB package is missing". The upgrade is exactly when that
 * should be repaired, because it is the only moment the installer touches an
 * existing host.
 *
 * Both must stay BEST-EFFORT: neither a missing release asset nor an apt failure
 * may fail an update, because an update that dies here leaves a server whose new
 * source is on disk and whose service is mid-restart.
 *
 * Run: npx tsx tests/installer-provides-msi-toolchain.test.ts
 */
// The apt-get patterns accept install.sh's optional "${APT_LOCK_WAIT[@]}" (the dpkg-lock wait,
// tests/installer-waits-for-apt-lock.test.ts) between `apt-get` and `install`.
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
const install = readFileSync(join(ROOT, "install.sh"), "utf8");

// The updater is written by install.sh through a QUOTED heredoc, so what the
// file contains is what the host runs. Extract it and assert against that, not
// against install.sh as a whole — an assertion that reads the whole file cannot
// tell the installer's behaviour from the updater's, which is the exact
// confusion that let this gap exist.
//
// Matched by the heredoc's own terminator rather than by the destination path.
// This regex used to pin `cat >> /usr/local/bin/exsiem-update`, and it broke the
// moment the destination became a variable — so the gate went red for a change
// that did not touch anything it is about. The terminator is the part that
// identifies this heredoc; the path is not.
const updater = (() => {
  const m = install.match(/cat >> \S+ <<'UPDATEEOF'\n([\s\S]*?)\nUPDATEEOF\n/);
  return m ? m[1] : "";
})();

console.log("\n── the updater is extractable at all ──");
ok(updater.length > 500, `exsiem-update is written through a quoted heredoc (${updater.length} chars extracted)`);

console.log("\n── a FRESH install gets both halves ──");
{
  // Pin what the installer DOES, not how it spells it: the per-tool
  // `command -v msibuild || missing+=(msitools)` line this used to match was
  // folded into the shared EXSIEM_BASE_TOOLS list, and a gate that matches a
  // spelling goes red on a correct refactor and quiet on a wrong one.
  const baseTools = /readonly EXSIEM_BASE_TOOLS=\(([\s\S]*?)\n\)/.exec(install)?.[1] ?? "";
  ok(/^\s*"msibuild:msitools"/m.test(baseTools),
    "install.sh lists msibuild:msitools among the base tools");
  // Live lines only — commenting the install out must not keep this green.
  const preflight = install.slice(install.indexOf("preflight_checks() {"))
    .split("\n").filter((l) => !/^\s*#/.test(l)).map((l) => l.replace(/\s#.*$/, "")).join("\n");
  ok(/mapfile -t missing < <\(_missing_base_tools\)/.test(preflight) &&
     /^\s*apt-get (?:"\$\{APT_LOCK_WAIT\[@\]\}" )?install -y "\$\{missing\[@\]\}"/m.test(preflight),
    "…and preflight_checks apt-installs every base tool the host is missing");
  ok(/apt-get (?:"\$\{APT_LOCK_WAIT\[@\]\}" )?install -y "\$\{missing\[@\]\}"/.test(install),
    "…and that list is actually installed, not just reported");
  ok(/fetch-agent-msi\.sh/.test(install),
    "install.sh caches the MSI from the release");
}

console.log("\n── an UPGRADE gets both halves too ──");
{
  ok(/command -v msibuild/.test(updater) && /apt-get (?:"\$\{APT_LOCK_WAIT\[@\]\}" )?install -y -qq msitools/.test(updater),
    "exsiem-update installs msitools when the host does not have it");
  ok(/fetch-agent-msi\.sh/.test(updater),
    "exsiem-update refreshes the cached MSI");

  // Order matters: installing the tool AFTER the fetch would still work, but the
  // fetch is the step whose success message claims the page can serve the MSI.
  const toolAt = updater.search(/apt-get (?:"\$\{APT_LOCK_WAIT\[@\]\}" )?install -y -qq msitools/);
  const fetchAt = updater.indexOf("fetch-agent-msi.sh");
  ok(toolAt >= 0 && fetchAt >= 0 && toolAt < fetchAt,
    "…and installs the tool BEFORE caching the package, so the two land together");
}

console.log("\n── neither may fail the update ──");
{
  // The apt attempt is guarded and its failure is a warn, never a die.
  const block = updater.slice(Math.max(0, updater.indexOf("command -v msibuild")),
                              updater.indexOf("fetch-agent-msi.sh"));
  ok(block.length > 0 && !/\bdie\b/.test(block),
    "the msitools step cannot abort an upgrade (no `die` in its block)");
  ok(/warn "msitools could not be installed/.test(updater),
    "…it warns with the manual remedy instead");
  const fetchBlock = updater.slice(updater.indexOf("fetch-agent-msi.sh"));
  ok(!/\bdie\b/.test(fetchBlock.slice(0, 400)),
    "the MSI fetch cannot abort an upgrade either");
}

console.log(`\n  Installer MSI toolchain: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ A fresh install and an upgrade both end up able to serve the Windows MSI.");
