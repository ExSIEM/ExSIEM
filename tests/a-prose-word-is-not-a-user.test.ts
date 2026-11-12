/** ExSIEM — release regression test. */
/**
 * A word that follows "user" in a vendor's fixed message text is not an account.
 *
 * WHAT WAS WRONG. When a parser finds no user, a shared harvest reads the word
 * after "user" from the line. Two vendor phrasings put an ordinary word there on
 * every record of a kind:
 *
 *   Cisco ASA 113005 with the username hidden (the default for an unknown name):
 *     AAA user authentication Rejected : … : user = ***** : user IP = 203.0.113.7
 *   → user "authentication". Every hidden-name rejection in a password spray —
 *     the case Cisco's own advisory tells operators to watch — became one account.
 *
 *   Snort / Suricata / Cisco FTD intrusion events carrying the classification
 *     "Attempted User Privilege Gain"
 *   → user "Privilege" on each of them.
 *
 * A wrong user is worse than none: it merges unrelated events into one identity
 * for every rule that groups or counts by user.
 *
 * WHAT THIS PINS. Those records have NO user; a record of the same kind that
 * does name one still has it.
 *
 * Run: npx tsx tests/a-prose-word-is-not-a-user.test.ts
 */
process.env.DATABASE_URL ||= "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY ||= "0".repeat(64);
process.env.SESSION_SECRET ||= "test-session-secret-at-least-16-chars";

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) { if (cond) { passed++; console.log("  ✓ " + msg); } else { failed++; console.log("  ✗ " + msg); } }

const H = "<166>Jul 02 2026 11:00:00 asa-edge-01 : ";
const hidden = parseLogLine(H + "%ASA-6-113005: AAA user authentication Rejected : reason = Unspecified : server = 10.0.0.10 : user = ***** : user IP = 203.0.113.7");
ok(hidden.user === undefined, `ASA 113005 with a hidden username has no user  [${hidden.user}]`);
ok(hidden.action === "login_failed" && hidden.sourceIp === "203.0.113.7", "…and is still a failed login from its source address");

const named = parseLogLine(H + "%ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.0.0.10 : user = jdoe : user IP = 203.0.113.7");
ok(named.user === "jdoe", `ASA 113005 that names the user keeps it  [${named.user}]`);

const authz = parseLogLine(H + "%ASA-6-113005: AAA user authorization Rejected : reason = AAA failure : server = 10.0.0.10 : user = ***** : user IP = 203.0.113.7");
ok(authz.user === undefined, `an authorization rejection with a hidden username has no user  [${authz.user}]`);
ok(authz.action !== "login_failed", "…and an authorization rejection is not a failed login");

const ftd = parseLogLine("<113>Jul 02 2026 11:00:00 ftd-01 : %FTD-1-430001: SrcIP: 203.0.113.7, DstIP: 10.2.3.4, SrcPort: 51234, DstPort: 443, Protocol: tcp, Priority: 1, GID: 1, SID: 58722, Revision: 6, Message: SERVER-OTHER Apache Log4j logging remote code execution attempt, Classification: Attempted User Privilege Gain, User: Unknown, InlineResult: Blocked");
ok(ftd.user === undefined, `an FTD intrusion event classified "Attempted User Privilege Gain" has no user  [${ftd.user}]`);

const ftdNamed = parseLogLine("<113>Jul 02 2026 11:00:00 ftd-01 : %FTD-1-430001: SrcIP: 10.1.2.33, DstIP: 203.0.113.7, SrcPort: 51234, DstPort: 443, Protocol: tcp, Priority: 1, GID: 1, SID: 58722, Revision: 6, Message: MALWARE-CNC outbound connection, Classification: Attempted User Privilege Gain, User: CORP\\jdoe, InlineResult: Blocked");
ok(ftdNamed.user === "jdoe" || ftdNamed.user === "CORP\\jdoe", `…and one that names a user keeps it  [${ftdNamed.user}]`);

console.log(`\n  a-prose-word-is-not-a-user: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
