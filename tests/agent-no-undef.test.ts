/**
 * The agent runtime must not reference an identifier that is never defined.
 *
 * WHY THIS EXISTS. agent/exsiem-agent.js called execFileSync() in two places —
 * the service watchdog's probe and the console-issued uninstall's
 * `schtasks /Delete` / `launchctl unload` — without ever importing it. Under
 * "use strict" every call threw ReferenceError. Nothing noticed: the watchdog
 * swallowed it into stats.lastError, so the on-by-default tamper-resistance
 * loop never once checked the service on any platform, and the uninstall path
 * quietly reported "scheduled task could not be removed". Node does not check
 * this at load time (a ReferenceError is a runtime error at the call site), and
 * at the time eslint.config.js ignored agent/ entirely ("the agent (plain JS
 * with its own tests)"), so no-undef, which is in js.configs.recommended and
 * would have flagged both lines, never ran on it. agent/ is in the lint scope
 * now (eslint.config.js "exsiem/agent", ratcheted by tools/lint-ratchet.mjs);
 * this gate stays as the fast, focused check that fails on the one rule that
 * matters here, independent of the baseline.
 *
 * WHAT THIS DOES. Runs ESLint's no-undef — that rule ONLY, so the agent's
 * other pre-existing recommended-rule findings do not make this gate noisy —
 * over every agent/*.js with Node + ES2024 globals, and fails on any finding.
 * __EXSIEM_SEA_CONFIG__ is a global the single-executable build injects
 * (tools/build-agent-exe / exsiem-agent-sea.js), so it is declared for that
 * file rather than reported.
 *
 * Run:  npx tsx tests/agent-no-undef.test.ts
 */
import { ESLint } from "eslint";
import globals from "globals";
import { dirname, join, relative } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const eslint = new ESLint({
  cwd: ROOT,
  // Do not load eslint.config.js: this gate is about one rule on one directory,
  // and must stay red-capable on its own even if the config's scope changes.
  overrideConfigFile: true,
  ignore: false,
  overrideConfig: [
    {
      files: ["agent/**/*.js"],
      languageOptions: {
        ecmaVersion: "latest",
        sourceType: "commonjs",
        globals: { ...globals.node, ...globals.es2024 },
      },
      rules: { "no-undef": "error" },
    },
    {
      // Injected by the SEA build; not a defect.
      files: ["agent/exsiem-agent-sea.js"],
      languageOptions: { globals: { __EXSIEM_SEA_CONFIG__: "readonly" } },
    },
  ],
});

const results = await eslint.lintFiles(["agent/*.js"]);
ok(results.length >= 40, `linted the agent runtime (${results.length} files)`);

const findings: string[] = [];
for (const r of results) {
  for (const m of r.messages) {
    findings.push(`${relative(ROOT, r.filePath)}:${m.line}:${m.column} ${m.message}`);
  }
}
ok(findings.length === 0,
  `no agent file references an undefined identifier${findings.length ? ` — ${findings.length} finding(s):\n      ${findings.join("\n      ")}` : ""}`);

// ESLint reports the path as the platform spells it — backslashes on the
// Windows lane — so the file is found with the separators normalised.
const isAgentJs = (filePath: string) => filePath.replace(/\\/g, "/").endsWith("/agent/exsiem-agent.js");
ok(isAgentJs("D:\\a\\ExSIEM-fixed\\agent\\exsiem-agent.js") && isAgentJs("/home/x/agent/exsiem-agent.js"),
  "the core is found by its path on Windows and on Linux");
const agentJs = results.find((r) => isAgentJs(r.filePath));
ok(!!agentJs && agentJs.messages.every((m) => !/execFileSync/.test(m.message)),
  "exsiem-agent.js: execFileSync is defined where the watchdog and the uninstall path call it");

console.log(`\n${failed === 0 ? "✅" : "❌"} agent-no-undef: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }
