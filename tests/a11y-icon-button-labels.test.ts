/**
 * Icon-only action buttons carry an accessible name (aria-label).
 *
 * The 2.550.0 feature/button audit flagged 35 icon-only <Button>/<button> controls
 * (their only child is an icon like Trash2/Pencil/Copy/ChevronUp, no visible text) that
 * exposed no accessible name — a screen reader announced only "button" (A11Y-001..035).
 * Each now carries a descriptive aria-label naming the action and, where in scope, the
 * target. This pins those labels so a refactor can't silently drop them again.
 *
 * Source-invariant across the flagged client pages. Removing an aria-label trips the
 * file's assertion.
 *
 * Usage: npx tsx tests/a11y-icon-button-labels.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PAGES = join(__dirname, "..", "client", "src", "pages");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// file -> the aria-label fragments that must be present (one per flagged control).
const EXPECT: Record<string, string[]> = {
  "agent-detection-rules.tsx": ["Delete detection rule"],
  "agent-groups.tsx": ["Delete agent group"],
  "agents.tsx": ["Copy install command", "Copy API key for agent"],
  "ai-task-assignments.tsx": ["Delete task assignment"],
  "case-detail.tsx": ["Add evidence"],
  "custom-dashboards.tsx": ["Edit dashboard"],
  "dashboard.tsx": ["Copy IOC value", "View MITRE technique"],
  "data-fields.tsx": ["Edit field", "Delete field"],
  "exql-explorer.tsx": ["Close syntax reference"],
  "federated-search.tsx": ["Delete search instance"],
  "integrations.tsx": ["Delete integration"],
  "ip-access-rules.tsx": ["Delete IP access rule"],
  "log-pipeline-rules.tsx": ["Move pipeline rule ${r.id} up", "Move pipeline rule ${r.id} down", "Delete pipeline rule"],
  "log-sources.tsx": ["Copy ingest endpoint URL", "Copy API token", "Delete parser"],
  // The user list lives on users.tsx (User Management embeds it as its Users tab).
  "users.tsx": ["Edit user", "Reset password for", "Delete user"],
  "sigma-rules.tsx": ["Delete sigma rule"],
  "soar-playbooks.tsx": ["Delete trigger node", "Delete action node", "Delete condition node", "Delete end node", "Close step properties"],
  "supply-chain.tsx": ["Remove trusted source"],
  "suppression-rules.tsx": ["Remove condition"],
  "threat-hunting.tsx": ["Remove evidence"],
  "threat-rules.tsx": ["Delete threat rule"],
};

let total = 0;
for (const [file, labels] of Object.entries(EXPECT)) {
  const src = readFileSync(join(PAGES, file), "utf8");
  for (const label of labels) {
    total++;
    // Match aria-label="<label>..." or aria-label={`<label>...`} (the label is a prefix).
    const esc = label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`aria-label=(?:"${esc}|\\{\`${esc})`);
    ok(re.test(src), `${file}: icon button labeled "${label}"`);
  }
}

console.log(`\n${total} icon-only controls checked; ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
