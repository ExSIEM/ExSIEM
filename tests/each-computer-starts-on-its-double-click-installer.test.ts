/** ExSIEM — release regression test. */
/**
 * The Agents page starts on the installer you double-click for the computer
 * you are browsing from: ExSIEMAgent.pkg on a Mac, ExSIEMAgent.exe on Windows.
 *
 * What it did instead: detectAgentOs() named a variant per platform, and those
 * names were written before the double-click installers existed. So a Mac
 * browser started on the Terminal script, even though the server now builds a
 * .pkg for every agent; and a Windows browser started on — and marked
 * "(detected)" — the MSI, which needs a package this server may not have
 * (during the private beta it has none, and the page falls back to the
 * PowerShell script), even though the catalogue lists the .exe first as "the
 * one that always works".
 *
 * Now the catalogue's order decides: a platform is offered the FIRST installer
 * listed for it, and the option named after the platform ("Windows", "macOS",
 * "Linux") is that one.
 *
 * Checks:
 *   1. real browser user-agents (Safari, Chrome, Firefox, Edge) on each platform
 *      start on the double-click installer;
 *   2. the catalogue: the .pkg listed before the script, labelled "macOS"; the
 *      script "macOS (Terminal script)"; each platform's lead option is the one
 *      named after it; no two options share a label;
 *   3. the page starts on what detectAgentOs returns, marks that option
 *      "(detected)", gives every option its own icon (the Apple on "macOS",
 *      the .pkg), and the .pkg's steps say how to check the agent runs;
 *   4. the install documents name only options the page has, and say a Mac
 *      starts on the .pkg;
 *   5. CI runs this gate.
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { AGENT_INSTALLER_OPTIONS, detectAgentOs, capabilityOsFor } from "../shared/agentInstallers";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const byOs = (os: string) => AGENT_INSTALLER_OPTIONS.find((o) => o.os === os);

// ───────────────────────── 1. real user-agents
console.log("\n1. each computer starts on its double-click installer");
{
  // Apple Silicon Macs still report "Intel Mac OS X 10_15_7" in every browser,
  // so the .pkg (built for x86_64 and arm64) is right for both.
  const MAC = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
  ];
  const WINDOWS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
  ];
  const LINUX = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
  ];
  const got = (uas: string[]) => [...new Set(uas.map((ua) => detectAgentOs(ua)))].join(", ");
  ok(MAC.every((ua) => detectAgentOs(ua) === "macos-pkg"),
    `a Mac (Safari, Chrome, Firefox, Edge) starts on the .pkg — macos-pkg (got ${got(MAC)})`);
  ok(byOs("macos-pkg")?.filename === "ExSIEMAgent.pkg", "…which downloads ExSIEMAgent.pkg");
  ok(WINDOWS.every((ua) => detectAgentOs(ua) === "windows-exe"),
    `Windows (Chrome, Edge, Firefox) starts on the .exe, not the MSI — windows-exe (got ${got(WINDOWS)})`);
  ok(byOs("windows-exe")?.filename === "ExSIEMAgent.exe", "…which downloads ExSIEMAgent.exe");
  ok(LINUX.every((ua) => detectAgentOs(ua) === "linux"),
    `Linux starts on the shell installer, which also runs on Debian (got ${got(LINUX)})`);
  // Unchanged: a platform with no installer is asked, not guessed.
  ok(detectAgentOs("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Version/17.4 Mobile/15E148 Safari/604.1") === null,
    "an iPhone is still not offered a Mac installer");
}

// ───────────────────────── 2. the catalogue decides
console.log("\n2. the catalogue: the option named after a platform is the one it starts on");
{
  const order = AGENT_INSTALLER_OPTIONS.map((o) => o.os);
  ok(order.indexOf("macos-pkg") >= 0 && order.indexOf("macos-pkg") < order.indexOf("macos"),
    `the .pkg is listed before the Terminal script (${order.join(", ")})`);
  ok(byOs("macos-pkg")?.label === "macOS", `the .pkg is labelled "macOS" (${byOs("macos-pkg")?.label})`);
  ok(byOs("macos")?.label === "macOS (Terminal script)", `the script is labelled "macOS (Terminal script)" (${byOs("macos")?.label})`);
  const labels = AGENT_INSTALLER_OPTIONS.map((o) => o.label);
  ok(new Set(labels).size === labels.length, "no two options share a label");
  for (const [platform, name] of [["windows", "Windows"], ["macos", "macOS"], ["linux", "Linux"]] as const) {
    const lead = AGENT_INSTALLER_OPTIONS.find((o) => capabilityOsFor(o.os) === platform);
    const named = AGENT_INSTALLER_OPTIONS.find((o) => o.label === name);
    ok(lead && named && lead.os === named.os,
      `${name}: the first installer listed for it is the one called "${name}" (${lead?.os} / ${named?.os})`);
  }
  ok(/double-click/i.test(byOs("macos-pkg")?.blurb ?? "") && /Open Anyway/.test(byOs("macos-pkg")?.blurb ?? ""),
    "the .pkg's description says double-click, and where to allow it the first time");
}

// ───────────────────────── 3. the page
console.log("\n3. the Agents page starts there and marks it");
{
  const page = read("client/src/pages/agents.tsx");
  ok(/const detectedOs = detectAgentOs\(/.test(page) && /useState<AgentInstallerOs \| "">\(detectedOs \?\? ""\)/.test(page),
    "the chosen installer starts as what detectAgentOs returns, and nothing else");
  ok(/\{detectedOs === o\.os && <span[^>]*>\(detected\)<\/span>\}/.test(page),
    "the option marked (detected) is that same installer");
  const icons = page.slice(page.indexOf("const OS_ICON"), page.indexOf("};", page.indexOf("const OS_ICON")));
  const iconOf = (os: string) => new RegExp(`(?:^|\\n)\\s*(?:"${os}"|${os.includes("-") ? "(?!)" : os}):\\s*(\\w+),`).exec(icons)?.[1];
  const missing = AGENT_INSTALLER_OPTIONS.filter((o) => !iconOf(o.os)).map((o) => o.os);
  ok(missing.length === 0, `every option has its own icon rather than the generic fallback (${missing.join(", ") || "all"})`);
  ok(iconOf("macos-pkg") === "Apple" && iconOf("macos") !== "Apple",
    `the Apple icon is on "macOS", the .pkg, not on the Terminal script (pkg: ${iconOf("macos-pkg")}, script: ${iconOf("macos")})`);
  const pkgSteps = page.slice(page.indexOf('data-testid="list-macos-pkg-steps"'), page.indexOf("</ol>", page.indexOf('data-testid="list-macos-pkg-steps"')));
  ok(pkgSteps.length > 0 && /launchctl list com\.exsiem\.agent/.test(pkgSteps),
    "the .pkg's steps say how to check the agent is running (launchctl list com.exsiem.agent)");
}

// ───────────────────────── 4. the documents
console.log("\n4. the install documents name only options the page has");
{
  const labels = new Set(AGENT_INSTALLER_OPTIONS.map((o) => o.label));
  for (const doc of ["README.md", "GETTING_STARTED.md", "DEPLOYMENT.md", "docs/CONFIGURATION.md"]) {
    const text = read(doc);
    // An option name with a qualifier in brackets is a label; it must exist.
    const named = [...text.matchAll(/\*\*((?:Windows|macOS|Linux) \([^)*]+\))\*\*/g)].map((m) => m[1]);
    const unknown = named.filter((n) => !labels.has(n));
    ok(unknown.length === 0, `${doc}: every option it names is on the page (${unknown.join("; ") || named.join("; ") || "none named"})`);
  }
  const readme = read("README.md");
  const gs = read("GETTING_STARTED.md");
  ok(/starts on[\s\S]{0,140}`\.pkg` on a Mac/.test(readme), "README's three steps say the dropdown starts on the .pkg on a Mac");
  ok(/\*\*macOS\*\* — the option a Mac browser starts\s+on — is `ExSIEMAgent\.pkg`/.test(readme), "README's Mac paragraph: macOS is the .pkg, and a Mac starts on it");
  ok(/pick \*\*macOS\*\* — the page starts on it when you open it from a\s+Mac/.test(gs) && /\*\*macOS \(Terminal script\)\*\*/.test(gs),
    "GETTING_STARTED: pick macOS (the .pkg, where a Mac starts), or macOS (Terminal script)");
}

// ───────────────────────── 5. CI
console.log("\n5. wiring");
{
  ok(/run: npx tsx tests\/each-computer-starts-on-its-double-click-installer\.test\.ts/.test(read(".github/workflows/ci.yml")),
    "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) {
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}
