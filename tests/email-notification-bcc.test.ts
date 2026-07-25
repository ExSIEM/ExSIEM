/**
 * Multi-recipient alert emails must hide recipients in BCC, not disclose every address
 * in the To header (server/integrationService.ts sendEmailNotification).
 *
 * sendEmailNotification is the email sender for BOTH real alert-delivery paths (the
 * `email` channel in realtimePipeline and the `email_smtp` connector). It passed a
 * multi-recipient distribution list straight to SendGrid as `to:`, so SendGrid built
 * one personalization whose visible To header exposed every recipient's address to all
 * the others — e.g. an external MSSP analyst and every SOC member seeing each other on
 * every alert. Both sibling senders (emailService.ts maintenance alerts + scheduled
 * reports) already fix this by BCC-ing a >1 recipient list behind a neutral From. This
 * brings the alert path in line: >1 recipient → { to: from, bcc: recipients }; a single
 * recipient stays in To.
 *
 * Behavioral: monkeypatch SendGrid's send to capture the envelope.
 * Run: npx tsx tests/email-notification-bcc.test.ts
 */
process.env.SENDGRID_API_KEY = "SG.testkey-not-real";
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

import { MailService } from "@sendgrid/mail";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

let captured: any = null;
// Capture the envelope instead of hitting SendGrid. Prototype patch → the module-level
// `new MailService()` instance uses it (method lookup is dynamic).
(MailService.prototype as any).send = async (msg: any) => { captured = msg; return [{ statusCode: 202 }, {}]; };

const payload: any = { severity: "high", title: "Suspicious login", message: "m", source: "auth", timestamp: new Date().toISOString() };

async function main() {
  const { sendEmailNotification } = await import("../server/integrationService");

  // Multi-recipient (comma string): every address must be in BCC, none disclosed in To.
  captured = null;
  const r1 = await sendEmailNotification({ to: "soc-lead@acme.com, mssp@vendor.com, ciso@acme.com" }, payload);
  ok(r1.success === true, "multi-recipient send succeeds");
  const bcc1 = Array.isArray(captured?.bcc) ? captured.bcc : (captured?.bcc ? [captured.bcc] : []);
  ok(bcc1.length === 3 && ["soc-lead@acme.com", "mssp@vendor.com", "ciso@acme.com"].every(a => bcc1.includes(a)),
    "all 3 recipients are in BCC (hidden from each other)");
  ok(!(Array.isArray(captured?.to) && captured.to.length > 1),
    "the visible To is NOT the full recipient list (no cross-disclosure)");
  ok(typeof captured?.to === "string" && !captured.to.includes("mssp@vendor.com"),
    "the visible To is a single neutral From address, not a recipient list");

  // Multi-recipient (array form via toEmails) behaves the same.
  captured = null;
  await sendEmailNotification({ toEmails: ["a@x.com", "b@y.com"] }, payload);
  const bcc2 = Array.isArray(captured?.bcc) ? captured.bcc : [];
  ok(bcc2.includes("a@x.com") && bcc2.includes("b@y.com"), "array-form multi-recipient also BCCs every address");

  // Single recipient: stays in To (nothing to disclose), no BCC.
  captured = null;
  await sendEmailNotification({ to: "solo@acme.com" }, payload);
  const to3 = Array.isArray(captured?.to) ? captured.to : [captured?.to];
  ok(to3.includes("solo@acme.com"), "a single recipient stays in the To header");
  ok(!captured?.bcc || (Array.isArray(captured.bcc) && captured.bcc.length === 0), "a single recipient uses no BCC");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Alert email BCC privacy: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Multi-recipient alert emails BCC their recipients — no address is disclosed to the others.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
