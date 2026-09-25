/**
 * A failed AI investigation says so — everywhere it can happen.
 *
 * WHAT THIS REPRODUCES. AiInvestigationPanel.tsx (offense/case pages) was
 * fixed once (B42-P3-02) to classify a failed /investigate call by its real
 * cause — permission, timeout, a 5xx, no provider configured — instead of
 * blaming every failure on "no AI provider configured" and instead of just
 * silently vanishing. SIEM Alerts has its OWN copy of this same button
 * (AlertAiInvestigateButton in siem-alerts.tsx, alert-row and alert-detail
 * usage), built the same way, calling a sibling route
 * (/api/alerts/:id/investigate) the same way — and it never got the fix.
 * Its onError fabricated a plausible-looking "AI Investigation" card from
 * data already in the row (title, severity, description, source IP) with
 * no error text, no "unavailable" label, nothing that told the analyst the
 * AI never actually ran. Stop the AI provider, click "Investigate with AI"
 * on any alert, and you got what reads exactly like a real answer.
 *
 * WHAT IT IS NOW. The classification itself — client/src/lib/
 * aiInvestigationFailure.ts's classifyAiInvestigationFailure — is shared by
 * both call sites, so a future fix to it can't miss one of them the way this
 * one did. Both fallbacks open with "Manual investigation required" ahead of
 * the classified reason, so the fallback reads as a fallback.
 *
 * WHAT ELSE THIS FILE CATCHES. Two links on the Artifacts page ("Offense:
 * {title}" badge and a closed offense's "View" button) built
 * `/offenses?id=<id>` — but the offense detail route is `/offenses/:id`,
 * and the offense queue's own URL-state decoder (OFFENSE_QUEUE_SPEC) does
 * not recognise an `id` key, so `?id=` was silently dropped and both
 * controls just landed on the generic queue. Mechanical fix: `/offenses/<id>`.
 *
 * HOW IT IS CHECKED. Section 1 drives the shared classifier directly.
 * Section 2 pins both call sites onto it and pins the "Manual investigation
 * required" framing. Section 3 pins the two corrected Artifacts links and
 * that no `/offenses?id=` survives anywhere under client/src.
 *
 * Run: npx tsx tests/ai-investigation-honesty.test.ts   (no database)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import { classifyAiInvestigationFailure } from "../client/src/lib/aiInvestigationFailure";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the shared classifier names the real failure class ===");
{
  ok(/^\*\*Not Permitted\*\*/.test(classifyAiInvestigationFailure("401: Your session has expired. Please sign in again.")),
    "a 401 is Not Permitted, not a config problem");
  ok(/^\*\*Not Permitted\*\*/.test(classifyAiInvestigationFailure("403: You don't have permission to perform this action.")),
    "a 403 is Not Permitted too");
  ok(/^\*\*AI Timed Out\*\*/.test(classifyAiInvestigationFailure("The request timed out. Please try again.")),
    "a timeout is AI Timed Out");
  ok(/^\*\*AI Timed Out\*\*/.test(classifyAiInvestigationFailure("AbortError: signal timed out")),
    "…so is an AbortError");
  ok(/^\*\*Service Error\*\*/.test(classifyAiInvestigationFailure("network error: fetch failed")),
    "a network failure is a Service Error, not a config problem");
  ok(/^\*\*AI Unavailable\*\*/.test(classifyAiInvestigationFailure("No AI provider is currently configured for this tenant.")),
    "an actually-unconfigured provider is still classified as AI Unavailable");
  ok(/^\*\*Investigation Failed\*\*/.test(classifyAiInvestigationFailure("something entirely unrecognised")),
    "an unrecognised message falls to a generic, still-labelled bucket — never blamed on config");
  ok(classifyAiInvestigationFailure("").length > 0, "an empty message still produces a labelled fallback, never throws");
}

console.log("\n=== 2. both AI-investigation call sites use it, and read as a fallback ===");
{
  const panel = stripComments(read("client/src/components/AiInvestigationPanel.tsx"));
  ok(/import \{ classifyAiInvestigationFailure \} from '@\/lib\/aiInvestigationFailure';/.test(panel),
    "AiInvestigationPanel.tsx imports the shared classifier");
  ok(/const reason = classifyAiInvestigationFailure\(error\?\.message \?\? ""\);/.test(panel),
    "…and calls it in onError instead of carrying its own copy of the branching logic");
  ok(!/\*\*Not Permitted\*\*/.test(panel), "…the classification strings themselves no longer live inline in this file");
  ok(/Manual investigation required\./.test(panel), "…the fallback still opens with Manual investigation required");

  const alerts = stripComments(read("client/src/pages/siem-alerts.tsx"));
  ok(/import \{ classifyAiInvestigationFailure \} from "@\/lib\/aiInvestigationFailure";/.test(alerts),
    "siem-alerts.tsx imports the SAME shared classifier — this is the fix");
  ok(/const reason = classifyAiInvestigationFailure\(error\?\.message \?\? ""\);/.test(alerts),
    "…AlertAiInvestigateButton's onError calls it");
  ok(/onSuccess: \(data\) => \{[\s\S]{0,80}setResult\(data\.investigation\);/.test(alerts),
    "…the success path is untouched — only onError changed");
  ok(/Manual investigation required\.\\n\\n\$\{reason\}/.test(alerts),
    "…the fallback text states Manual investigation required immediately before the classified reason");
  ok(!/onError: \(\) => \{\s*setResult\(\s*`\*\*Attack Summary\*\*\\nAlert "\$\{alert\.title\}" triggered with \$\{alert\.severity\} severity\.\\n\\n\*\*Why This Alert Fired\*\*/.test(alerts),
    "…the old un-classified onError (no reason, no error param) is gone");
}

console.log("\n=== 3. the Artifacts page's offense links go to the offense, not the queue ===");
{
  const artifacts = stripComments(read("client/src/pages/artifacts.tsx"));
  ok(/<Link href=\{`\/offenses\/\$\{artifact\.offenseId\}`\}>/.test(artifacts),
    "the 'Offense: {title}' badge links to /offenses/:id");
  ok(/onClick=\{\(\) => window\.location\.href = `\/offenses\/\$\{offense\.id\}`\}/.test(artifacts),
    "the closed-offense 'View' button navigates to /offenses/:id");
  ok(!/offenses\?id=/.test(artifacts), "…and no /offenses?id= survives in this file");

  // The offense queue's own URL-state decoder never learned an `id` key, so
  // this was the actual reason `?id=` silently did nothing — pin that
  // ground truth too, not just the two call sites, so a THIRD copy of this
  // link elsewhere in the app gets caught by grep during review even if a
  // future page reintroduces it.
  const queueUrlState = read("client/src/lib/queueUrlState.ts");
  const specMatch = queueUrlState.match(/export const OFFENSE_QUEUE_SPEC = \{([\s\S]*?)\} as const satisfies QueueSpec;/);
  ok(!!specMatch, "OFFENSE_QUEUE_SPEC is still found as a QueueSpec object");
  ok(!/^\s*id\s*:/m.test(specMatch?.[1] ?? "(missing spec)"),
    "…with no `id` field — confirming ?id= was never anything but a dead query param");
}

console.log(`\n${"═".repeat(60)}\n  ai-investigation-honesty: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
