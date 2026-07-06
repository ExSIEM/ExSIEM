/**
 * Notification chat-injection guards — escapeSlackMrkdwn / escapeChatMarkdown
 *
 * payload.message / payload.source ultimately derive from ingested log content
 * (an alert description embeds the raw log source string and Source-IP line), so
 * they are attacker-influenceable with no admin access. Before this fix they were
 * interpolated raw into Slack mrkdwn, Teams/Discord/Mattermost markdown, and
 * Google Chat rich text — letting a crafted log line inject a `<url|text>` /
 * `[text](url)` phishing link or a `<!channel>` mass-mention ping into a SOC's
 * alert channel. These guards neutralize that.
 *
 * Run:  npx tsx tests/notification-injection.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const { escapeSlackMrkdwn, escapeChatMarkdown } = await import("../server/integrationService");

  console.log("\n── Slack mrkdwn: link/mention syntax is neutralized ──");
  // Slack renders <url|text> as a hyperlink and <!channel> as a ping. Escaping
  // the angle brackets to entities defuses both while keeping the text readable.
  const slackEvil = "<https://evil.tld|Click here> and <!channel> now";
  const slackOut = escapeSlackMrkdwn(slackEvil);
  ok(!slackOut.includes("<https://evil.tld|"), "Slack: <url|text> link neutralized");
  ok(!slackOut.includes("<!channel>"), "Slack: <!channel> mention neutralized");
  ok(slackOut.includes("&lt;") && slackOut.includes("&gt;"), "Slack: angle brackets became entities");
  ok(escapeSlackMrkdwn("a & b < c > d") === "a &amp; b &lt; c &gt; d", "Slack: & < > all escaped");

  console.log("\n── Markdown chat (Teams/Discord/Mattermost): phishing link neutralized ──");
  const mdEvil = "[Reset your password](https://evil.tld)";
  const mdOut = escapeChatMarkdown(mdEvil);
  ok(!/\]\(https/.test(mdOut), "Markdown: [text](url) link syntax broken");
  ok(mdOut.includes("\\[") && mdOut.includes("\\]"), "Markdown: brackets backslash-escaped");
  ok(mdOut.includes("\\(") && mdOut.includes("\\)"), "Markdown: parens backslash-escaped");
  ok(escapeChatMarkdown("<@everyone>").includes("\\<"), "Markdown: angle-bracket mention escaped");
  ok(escapeChatMarkdown("**bold**") === "\\*\\*bold\\*\\*", "Markdown: emphasis markers escaped");

  console.log("\n── benign text is preserved (readable) ──");
  ok(escapeSlackMrkdwn("Failed login from host db-01") === "Failed login from host db-01", "Slack: plain text unchanged");
  ok(escapeChatMarkdown("Failed login from host db-01") === "Failed login from host db-01", "Markdown: plain text unchanged");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Notification injection guards: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ All notification-injection tests passed!");
}

main().catch(e => { console.error("crash:", e); process.exit(2); });
