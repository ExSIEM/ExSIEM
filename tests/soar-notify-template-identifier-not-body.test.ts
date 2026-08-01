/**
 * Regression: a SOAR notification's body was the literal template IDENTIFIER.
 *
 * DEFECT (server/soarEngine.ts, send_notification): the payload body resolved as
 *   config.message || config.template || triggerData.description || …
 * with `config.template` ahead of the trigger description. Ten of the shipped
 * out-of-box playbook steps set `template` to a bare snake_case identifier naming
 * a canned message — "ransomware_emergency", "brute_force_blocked",
 * "phishing_user_notice", "data_exfiltration_alert", … — not to prose. So the page
 * that reached the on-call had a body of literally `ransomware_emergency`, and it
 * also SHADOWED the real alert description that this very chain had been rewritten
 * to surface.
 *
 * FIX: treat a whitespace-free template value as a template NAME rather than a
 * message and fall through to the description. A template carrying real prose is
 * still honoured as the body, and an explicit `config.message` still wins — so the
 * earlier "config.message was dropped / body rendered undefined" fix is preserved.
 *
 * This asserts the resolution the engine performs, and pins the shipped pack's
 * actual authoring style so the defect can't silently return.
 *
 * Run:
 *   npx tsx tests/soar-notify-template-identifier-not-body.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const engine = readFileSync(join(here, "..", "server", "soarEngine.ts"), "utf8");
const pack = readFileSync(join(here, "..", "server", "outOfBoxPlaybooks.ts"), "utf8");

// ── 1. The shipped pack really does author bare template identifiers ────────
const templateVals = Array.from(pack.matchAll(/template:\s*"([^"]*)"/g)).map((m) => m[1]);
const bareIdentifiers = templateVals.filter((v) => v.trim() !== "" && !/\s/.test(v));
ok(templateVals.length > 0, "the shipped playbook pack authors `template:` on send_notification steps");
ok(bareIdentifiers.length > 0,
  `the pack authors bare template IDENTIFIERS (found ${bareIdentifiers.length}: ${bareIdentifiers.slice(0, 3).join(", ")}…) — these must never become the body`);

// ── 2. The engine discriminates prose from an identifier ────────────────────
ok(/const\s+rawTemplate\s*=/.test(engine) && /const\s+templateBody\s*=/.test(engine),
  "the engine derives a templateBody separately from the raw template value");
ok(/\/\\s\/\.test\(rawTemplate\)/.test(engine) || /\/\\s\/\s*\.test\(\s*rawTemplate\s*\)/.test(engine),
  "templateBody is gated on the value containing whitespace (prose), not on it merely being present");
ok(!/message:\s*config\.message\s*\|\|\s*config\.template\b/.test(engine),
  "the raw config.template is no longer used directly as the message body (the defect)");
ok(/message:\s*config\.message\s*\|\|\s*templateBody\s*\|\|\s*context\.triggerData\?\.description/.test(engine),
  "the body chain is: explicit message → prose template → trigger description");

// ── 3. Replicate the engine's exact resolution and check the outcomes ───────
// Mirrors the expression under test; if the engine's chain changes, assertion 6 fails.
const resolve = (config: any, triggerData: any, playbookName = "PB") => {
  const rawTemplate = typeof config.template === "string" ? config.template.trim() : "";
  const templateBody = /\s/.test(rawTemplate) ? rawTemplate : undefined;
  return config.message || templateBody || triggerData?.description || triggerData?.message
    || `Playbook "${playbookName}" triggered.`;
};

const alert = { description: "Ransomware canary tripped on WKS-008", severity: "critical" };

ok(resolve({ template: "ransomware_emergency" }, alert) === alert.description,
  "a bare identifier does NOT become the body — the alert description is used instead");
ok(resolve({ template: "brute_force_blocked" }, alert) !== "brute_force_blocked",
  "the on-call never receives `brute_force_blocked` as the page body");
ok(resolve({ template: "Ransomware detected — isolate the host now." }, alert)
   === "Ransomware detected — isolate the host now.",
  "a template containing real prose IS still used as the body (the prior fix is preserved)");
ok(resolve({ message: "explicit body", template: "ransomware_emergency" }, alert) === "explicit body",
  "an explicit config.message still wins over everything (the prior fix is preserved)");
ok(resolve({ template: "ransomware_emergency" }, {}) === 'Playbook "PB" triggered.',
  "with no description and only an identifier, the generic fallback is used — never the identifier");
ok(resolve({}, alert) === alert.description,
  "with no template at all, the description is still surfaced (no regression)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
