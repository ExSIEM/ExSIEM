/**
 * Scheduled-report email delivery.
 *
 * The scheduler generated + persisted a report but never emailed the configured
 * recipients — so a "scheduled report" delivered nothing to anyone. It now calls
 * sendScheduledReportEmail after persisting. This pins the sender's resilience
 * (best-effort: no recipients / no mail key → false, never throws — a delivery
 * problem must not fail the run) and the flush-path... scheduler wiring.
 *
 * SENDGRID_API_KEY is intentionally left unset so the send short-circuits.
 */
delete process.env.SENDGRID_API_KEY;
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { sendScheduledReportEmail } = await import("../server/emailService.ts");

  console.log("\n=== sendScheduledReportEmail is best-effort (never throws) ===");
  ok((await sendScheduledReportEmail([], { reportName: "Weekly" })) === false, "no recipients → false");
  ok((await sendScheduledReportEmail(["  ", ""], { reportName: "Weekly" })) === false, "only blank recipients → false");

  let threw = false, result = true;
  try {
    result = await sendScheduledReportEmail(["soc@corp.example"], {
      reportName: "Weekly Compliance", tenantName: "Acme", format: "pdf",
      pdfBuffer: Buffer.from("%PDF-1.4 fake report bytes"), downloadUrl: "https://exsiem/report/1", periodDays: 7,
    });
  } catch { threw = true; }
  ok(!threw, "a real recipient with no SENDGRID key does not throw");
  ok(result === false, "with email disabled (no key) it reports not-sent (false), not a false success");

  let threw2 = false;
  try { await sendScheduledReportEmail(["x@y.com"], { reportName: "R", pdfBuffer: undefined, downloadUrl: null }); }
  catch { threw2 = true; }
  ok(!threw2, "handles a missing PDF buffer + null download url without throwing");

  console.log("\n=== the scheduler actually calls the sender (source-invariant) ===");
  const src = readFileSync(join(__dirname, "..", "server", "reportScheduler.ts"), "utf8");
  // Both run paths now share executeSchedule, whose mailer dependency defaults to
  // sendScheduledReportEmailDetailed (the same send, with the reason the row records).
  ok(/const sent = await deps\.mail\(recipients, \{/.test(src) && /return sendScheduledReportEmailDetailed\(recipients, opts\);/.test(src),
    "the run delivers to recipients via the scheduled-report mailer (sendScheduledReportEmailDetailed, through the run's mail dependency)");
  ok(/pdfBuffer, downloadUrl/.test(src), "the PDF + download link are passed to the sender");
  ok(/Array\.isArray\(sched\.recipients\)/.test(src), "recipients come from the schedule row");
  // The delivery must be best-effort so it can't fail the run / block the CAS.
  ok(/catch \(mailErr[\s\S]{0,120}Scheduled report email failed/.test(src), "a delivery failure is caught, not propagated");

  console.log(`\n=== scheduled-report-email: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Scheduled reports are now delivered to their recipients (best-effort, PDF-attached).");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
