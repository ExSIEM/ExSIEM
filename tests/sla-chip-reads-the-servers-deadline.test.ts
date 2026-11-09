/**
 * The SOC Command Center's SLA chip is the server's deadline, or nothing.
 *
 * WHAT WAS WRONG. soc-command-center.tsx:157-169 hard-coded critical 8h /
 * high 24h / medium 72h / low 168h and counted from createdAt — a third SLA
 * clock beside the offense page's 8/24/72h and the cases' tenant policy. An
 * offense whose tenant policy said 4h read "6.2h left" in the queue.
 *
 * WHAT THIS PINS. client/src/lib/slaRemaining.ts is pure and is exercised
 * directly: a deadline in the future/past yields the right chip; no deadline,
 * or an unparseable one, yields NULL (the row shows nothing — not a number
 * nobody set). The page is pinned to read `offense.slaDeadline` through it,
 * to render the chip only when there is one, and to carry no severity table.
 *
 * Run: npx tsx tests/sla-chip-reads-the-servers-deadline.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { slaHoursRemaining, formatSla, slaChipFor } from "../client/src/lib/slaRemaining";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the pure helper: the server's deadline, or nothing ===");
{
  const now = Date.UTC(2026, 9, 6, 12, 0, 0);
  const iso = (hoursFromNow: number) => new Date(now + hoursFromNow * 3_600_000).toISOString();
  ok(slaHoursRemaining(iso(4), now) === 4, "4h away → 4 hours remaining");
  ok(slaHoursRemaining(iso(-1.5), now) === -1.5, "1.5h past → −1.5 (breached)");
  ok(slaHoursRemaining(null, now) === null && slaHoursRemaining(undefined, now) === null && slaHoursRemaining("", now) === null,
    "no deadline → null, never a number");
  ok(slaHoursRemaining("not a date", now) === null, "an unparseable deadline → null");

  ok(formatSla(-1.5)?.label === "BREACHED 1.5h" && formatSla(-1.5)?.color === "text-red-500", "breached chip");
  ok(formatSla(1.5)?.label === "90m left" && formatSla(1.5)?.color === "text-red-400", "under 2h → minutes, red");
  ok(formatSla(4)?.label === "4.0h left" && formatSla(4)?.color === "text-orange-400", "under 8h → tenths, orange");
  ok(formatSla(30)?.label === "30h left" && formatSla(30)?.color === "text-green-400", "8h and over → whole hours, green");
  ok(formatSla(null) === null, "no remaining value → no chip");

  ok(slaChipFor(iso(30), now)?.label === "30h left", "slaChipFor composes the two");
  ok(slaChipFor(null, now) === null && slaChipFor(undefined, now) === null, "…and is null without a deadline — the row shows nothing");
}

console.log("\n=== 2. the page reads the server's field through it, and invents nothing ===");
{
  const soc = read("client/src/pages/soc-command-center.tsx");
  ok(/import \{ slaChipFor \} from "@\/lib\/slaRemaining";/.test(soc), "the page imports the helper");
  ok(/slaDeadline\?: string \| null;/.test(soc), "the offense row type carries slaDeadline");
  ok(/const slaChip = slaChipFor\(offense\.slaDeadline\);/.test(soc), "the chip is built from offense.slaDeadline");
  ok(/\{slaChip && \(\s*<span className=\{`text-xs font-medium ml-auto \$\{slaChip\.color\}`\}[^>]*data-testid="offense-sla-chip">\s*SLA: \{slaChip\.label\}/.test(soc),
    "…and rendered only when there is one");
  ok(!/function slaHoursRemaining\(/.test(soc) && !/function formatSla\(/.test(soc), "the page's own SLA functions are gone");
  ok(!/critical: 8,\s*high:\s*24,\s*medium:\s*72,\s*low:\s*168,/.test(soc) && !/slaHours \* 3_600_000/.test(soc),
    "…and so is the 8/24/72/168h table counted from createdAt");

  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  ok(/Priority Queue's \*\*SLA chip is the deadline the server computed from the tenant's SLA policy\*\*/.test(readme),
    "README's SOC Command Center row says where the chip comes from");
}

console.log(`\n=== sla-chip-reads-the-servers-deadline: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
