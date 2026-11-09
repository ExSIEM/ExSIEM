/**
 * An alert row links to its offense and its rule, names its owner, and shows its history.
 *
 * WHAT WAS WRONG. GET /api/siem/alerts spreads the whole row, so every alert
 * already reached the page with offenseId, assignedTo and correlationRuleId —
 * and siem-alerts.tsx rendered none of them. ruleName arrived as the
 * placeholder "Rule <uuid>" and was printed as text, so getting from an alert
 * to the rule that fired it meant copying a UUID into another page. Every
 * acknowledge, escalation and resolution wrote an alert_notes row and the
 * page never called GET /alerts/:id/notes, so the details dialog had no
 * history. A rules-page link had nowhere to land: the list query read no
 * rule filter.
 *
 * WHAT THIS PINS. Section 1 exercises client/src/lib/alertLinks.ts directly:
 * the real rule name wins when the row carries one, the placeholder becomes
 * a short id, a row with no rule gets no link, and the hrefs are the ones the
 * other pages answer. Section 2 pins the page: the row and the dialog render
 * the links and the owner, the list honours ?ruleId= (sent to the server AND
 * applied to the rows, so the filter is truthful before the list route reads
 * it — that server half lands with the detection-engineering workstream),
 * and the dialog reads the notes route.
 *
 * Run: npx tsx tests/alert-row-links-its-offense-rule-and-owner.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { alertRuleLabel, alertRuleHref, alertOffenseHref, alertsForRuleHref } from "../client/src/lib/alertLinks";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const RULE = "3f9c2a1b-7d4e-4c0a-9b1e-2f6d8a5c4e71";

console.log("\n=== 1. the label and the links ===");
{
  ok(alertRuleLabel({ ruleName: `Rule ${RULE}`, correlationRuleId: RULE }) === "Rule 3f9c2a1b…",
    "the placeholder 'Rule <uuid>' becomes a short id, not a 36-character string");
  ok(alertRuleLabel({ ruleName: "Office application spawning a shell", correlationRuleId: RULE }) === "Office application spawning a shell",
    "a real rule name is shown as is — the list route is being taught to join it, and the label prefers it the moment it arrives");
  ok(alertRuleLabel({ ruleName: null, correlationRuleId: null }) === null, "an alert with no rule gets no label at all");
  ok(alertRuleLabel({ ruleName: "Imported detector", correlationRuleId: null }) === "Imported detector",
    "…but a name without an id is still shown (as text, since there is nowhere to link)");
  ok(alertRuleHref({ correlationRuleId: RULE }) === `/correlation-rules?rule=${RULE}`,
    "the rule link opens the rules page filtered to that rule");
  ok(alertRuleHref({ correlationRuleId: null, ruleId: "legacy-1" }) === "/correlation-rules?rule=legacy-1",
    "…falling back to ruleId when the row carries only that");
  ok(alertRuleHref({ ruleName: "Imported detector" }) === null, "…and no link when there is no id");
  ok(alertOffenseHref("abc/def") === "/offenses/abc%2Fdef", "the offense link is the offense page, with the id encoded");
  ok(alertsForRuleHref(RULE) === `/siem-alerts?ruleId=${RULE}`, "the way back: the alerts page filtered to one rule");
}

console.log("\n=== 2. the page renders what the row already carried ===");
{
  const page = read("client/src/pages/siem-alerts.tsx");
  // Each declaration on its own: the interface gained fields between these
  // three (ruleInherited/ruleOpenable for policy propagation), and a pin on
  // their adjacency went red while the page still carried all three.
  const alertInterface = (page.match(/interface Alert \{[\s\S]*?\n\}/) ?? [""])[0];
  ok(["correlationRuleId", "offenseId", "assignedTo"].every((f) => new RegExp(`^\\s*${f}\\?: string \\| null;`, "m").test(alertInterface)),
    "the Alert interface declares offenseId, assignedTo and correlationRuleId");
  ok(/<AlertRuleLink alert=\{alert\} \/>/.test(page) && /const label = alertRuleLabel\(alert\);\s*const href = alertRuleHref\(alert\);/.test(page),
    "the row's rule is rendered through the helper, as a link");
  ok(!/\{alert\.ruleName && <span>Rule: \{alert\.ruleName\}<\/span>\}/.test(page), "…the bare text rendering is gone");
  ok(/<Link href=\{alertOffenseHref\(alert\.offenseId\)\}[^>]*data-testid=\{`link-alert-offense-\$\{alert\.id\}`\}>/.test(page),
    "the row links to its offense");
  ok(/\{alert\.assignedTo && <span data-testid=\{`alert-owner-\$\{alert\.id\}`\}>Owner: \{userLabel\(alert\.assignedTo\)\}<\/span>\}/.test(page),
    "…and names its owner through the assignable-users directory");
  ok(/<AlertRuleLink alert=\{selectedAlert\} fallback="N\/A" \/>/.test(page) && /data-testid="link-detail-offense"/.test(page)
     && /<span className="text-muted-foreground">Owner:<\/span> \{userLabel\(selectedAlert\.assignedTo\)\}/.test(page),
    "the details dialog carries the same three");

  ok(/const ruleIdFilter = new URLSearchParams\(searchString\)\.get\("ruleId"\)\?\.trim\(\) \?\? "";/.test(page),
    "?ruleId= is read from the page's URL");
  ok(/if \(ruleIdFilter\) alertQueryParams\.set\("ruleId", ruleIdFilter\);/.test(page), "…sent to the list route");
  // scopeTenant joined the key with the aggregated tenant view (phase 3): the tenant facet refetches the same way.
  ok(/queryKey: \['\/api\/siem\/alerts', severityFilter, statusFilter, searchTerm, ruleIdFilter, scopeTenant\]/.test(page),
    "…part of the query key, so changing it refetches");
  ok(/const matchesRule = !ruleIdFilter \|\| \(alert\?\.correlationRuleId \?\? alert\?\.ruleId\) === ruleIdFilter;/.test(page)
     && /return matchesStatus && matchesSeverity && matchesRule;/.test(page),
    "…and applied to the rows themselves, so the page is truthful before the server filters by it");
  ok(/data-testid="rule-filter-chip"/.test(page) && /data-testid="rule-filter-clear"/.test(page),
    "a chip says the list is filtered to a rule and offers the way out");

  ok(/queryKey: \[`\/api\/siem\/alerts\/\$\{selectedAlert\?\.id\}\/notes`\],\s*enabled: isDetailOpen && !!selectedAlert,/.test(page),
    "the dialog reads GET /alerts/:id/notes while it is open");
  // The comments among those rows are the dialog's Comments thread now
  // (tests/notes-and-comments-are-one-thread.test.ts); the history lists the rest.
  ok(/data-testid="alert-notes"/.test(page) && /const alertHistoryRows = alertHistory\(alertNotes\);/.test(page)
     && /\{alertHistoryRows\.map\(\(n\) => \(/.test(page) && /\{n\.noteType\.replace/.test(page),
    "…and renders each history row with its type, text, author and time");
}

console.log("\n=== 3. README ===");
{
  const readme = read("README.md");
  ok(/\*\*An alert row links to its offense and its rule and names its owner\*\*/.test(readme),
    "README's SIEM Alerts row says the row links out and shows its history");
}

console.log(`\n=== alert-row-links-its-offense-rule-and-owner: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
