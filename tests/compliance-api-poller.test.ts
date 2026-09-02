/**
 * Compliance API poller.
 *
 * WHAT IS WORTH TESTING HERE. Not "does it fetch" — that is one line and it
 * either works or 500s loudly. The failure modes of a paginated compliance feed
 * are all SILENT, and each one loses data in a way nothing downstream notices:
 *
 *   1. Persisting the cursor mid-loop. Each page is adjacent to the cursor you
 *      passed, so the unfetched pages are the NEWER ones between the response
 *      and the present. Save early and they are skipped permanently.
 *   2. At-least-once delivery. A retry re-delivers, so one outage becomes
 *      duplicate alerts unless the consumer dedupes on id.
 *   3. Chats reappearing when edited — the list is ordered by `updated_at`, so
 *      the same chat legitimately arrives twice and must be processed once.
 *   4. The N+1 chat fetch exhausting a budget shared with every other consumer
 *      in the organisation, and doing it QUIETLY.
 *
 * Plus the property that makes the whole design defensible: conversation text is
 * scanned and discarded, never persisted.
 *
 * Everything runs against a fake transport, so no credentials and no network.
 */

// A PLACEHOLDER, not a database. These server modules reach server/db, which
// throws at IMPORT time when DATABASE_URL is unset, and this gate runs in the
// DB-free `typecheck-and-tests` lane. Nothing here opens a connection.
//
// The VALUE imports below are dynamic for the same reason: ESM hoists every
// static import above this assignment, so one static server import is enough to
// reach server/db before the placeholder is set. `import type` stays static —
// types are erased at compile time and never trigger a module load.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import type { Fetcher } from "../server/complianceApiPoller";
const { pollComplianceApi } = await import("../server/complianceApiPoller");
const { batchLogWriter } = await import("../server/batchLogWriter");

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

const CONTENT_KEY = "sk-ant-api01-testkeytestkeytestkey";
const ADMIN_KEY = "sk-ant-admin01-testkeytestkeytestkey";

/** Capture what would be written, instead of writing it. */
function captureWrites(): { entries: any[]; restore: () => void } {
  const entries: any[] = [];
  const original = batchLogWriter.enqueueMany.bind(batchLogWriter);
  (batchLogWriter as any).enqueueMany = (rows: any[]) => {
    entries.push(...rows);
    return { accepted: rows.length, dropped: 0 };
  };
  return { entries, restore: () => { (batchLogWriter as any).enqueueMany = original; } };
}

function activity(id: string, type = "claude_chat_created") {
  return { id, created_at: "2026-08-05T10:00:00Z", type,
    actor: { type: "user_actor", email_address: "user@corp.com", user_id: "user_1", ip_address: "203.0.113.9" } };
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  Compliance API poller");
  console.log("═══════════════════════════════════════════════════════════");

  // ── 1. Cursor is adopted ONLY after the loop drains ─────────────────────
  {
    const cap = captureWrites();
    const urls: string[] = [];
    const fetcher: Fetcher = async (url) => {
      urls.push(url);
      const page = urls.length;
      return {
        status: 200, headers: {},
        json: async () => page === 1
          ? { data: [activity("act_1"), activity("act_2")], has_more: true, first_id: "act_1", last_id: "act_2" }
          : { data: [activity("act_3")], has_more: false, first_id: "act_3", last_id: "act_3" },
      };
    };
    const r = await pollComplianceApi({ apiKey: ADMIN_KEY, tenantId: "t1", fetcher });
    cap.restore();
    ok(r.activitiesIngested === 3, `drains every page before stopping (got ${r.activitiesIngested})`);
    ok(r.activityCursor === "act_3",
      `cursor is the FINAL page's first_id, adopted only after has_more=false (got ${r.activityCursor})`);
    ok(urls.length === 2, "paged exactly twice");
    ok(/before_id=act_1/.test(urls[1] ?? ""), "…walking forward with before_id, the documented direction");
  }

  // ── 2. A mid-loop failure must NOT advance the cursor ───────────────────
  // This is footgun 1 in its most damaging form: the pages that were never
  // fetched are the NEWER ones, so advancing here loses them forever.
  {
    const cap = captureWrites();
    let n = 0;
    const fetcher: Fetcher = async () => {
      n++;
      if (n === 1) return { status: 200, headers: {}, json: async () => ({ data: [activity("act_1")], has_more: true, first_id: "act_1", last_id: "act_1" }) };
      return { status: 500, headers: {}, json: async () => ({}) };
    };
    const r = await pollComplianceApi({ apiKey: ADMIN_KEY, tenantId: "t1", activityCursor: "act_prev", fetcher });
    cap.restore();
    ok(r.activityCursor === "act_prev",
      "a mid-loop failure leaves the cursor UNCHANGED — the unread pages are the newer ones");
    ok(r.incompleteReason !== null, "…and the run is reported incomplete rather than looking clean");
  }

  // ── 3. At-least-once: duplicate ids are collapsed ───────────────────────
  {
    const cap = captureWrites();
    let n = 0;
    const fetcher: Fetcher = async () => {
      n++;
      return { status: 200, headers: {}, json: async () => n === 1
        ? { data: [activity("act_1"), activity("act_2")], has_more: true, first_id: "act_1", last_id: "act_2" }
        : { data: [activity("act_2"), activity("act_3")], has_more: false, first_id: "act_3", last_id: "act_3" } };
    };
    const r = await pollComplianceApi({ apiKey: ADMIN_KEY, tenantId: "t1", fetcher });
    cap.restore();
    ok(r.activitiesIngested === 3,
      `a re-delivered activity is ingested once, not twice (got ${r.activitiesIngested})`);
  }

  // ── 4. 429 is reported, not swallowed ───────────────────────────────────
  {
    const cap = captureWrites();
    const fetcher: Fetcher = async () => ({ status: 429, headers: {}, json: async () => ({}) });
    const r = await pollComplianceApi({ apiKey: ADMIN_KEY, tenantId: "t1", fetcher });
    cap.restore();
    ok(r.rateLimited === 1 && /429/.test(r.incompleteReason ?? ""),
      "a 429 is surfaced as an incomplete cycle, not treated as an empty one");
  }

  // ── 5. The key-type mistake, named ──────────────────────────────────────
  {
    const cap = captureWrites();
    const fetcher: Fetcher = async () => ({ status: 200, headers: {}, json: async () => ({ data: [], has_more: false }) });
    const r = await pollComplianceApi({ apiKey: ADMIN_KEY, tenantId: "t1", scanChatContent: true, fetcher });
    cap.restore();
    ok(r.errors.some((e) => /Compliance Access Key/.test(e)),
      "asking for chat content with an Admin API key explains the key-type mismatch up front");
  }

  // ── 6. The N+1 cap is applied AND reported ──────────────────────────────
  {
    const cap = captureWrites();
    const chats = Array.from({ length: 10 }, (_, i) => ({ id: `claude_chat_${i}`, name: `Chat ${i}`,
      updated_at: "2026-08-05T10:00:00Z", user: { id: "u1", email_address: "u@corp.com" } }));
    const fetcher: Fetcher = async (url) => ({
      status: 200, headers: {},
      json: async () => /\/apps\/chats\?/.test(url)
        ? { data: chats, has_more: false, first_id: chats[0].id, last_id: chats[9].id }
        : { chat_messages: [{ id: "m1", role: "user", content: [{ type: "text", text: "hello" }] }] },
    });
    const r = await pollComplianceApi({
      apiKey: CONTENT_KEY, tenantId: "t1", scanChatContent: true, maxChatFetchesPerCycle: 3, fetcher,
    });
    cap.restore();
    ok(r.chatsListed === 10 && r.chatsScanned === 3, `cap honoured (listed ${r.chatsListed}, scanned ${r.chatsScanned})`);
    ok(r.chatsSkippedByCap === 7, "…the dropped count is carried");
    ok(/not scanned this cycle/.test(r.incompleteReason ?? ""),
      "…and stated, because a silent cap reads as 'we scanned everything'");
  }

  // ── 7. An edited chat arriving twice is scanned once ────────────────────
  {
    const cap = captureWrites();
    const dup = { id: "claude_chat_same", name: "Edited", updated_at: "2026-08-05T10:00:00Z",
      user: { id: "u1", email_address: "u@corp.com" } };
    const fetcher: Fetcher = async (url) => ({
      status: 200, headers: {},
      json: async () => /\/apps\/chats\?/.test(url)
        ? { data: [dup, dup], has_more: false, first_id: dup.id, last_id: dup.id }
        : { chat_messages: [{ id: "m1", role: "user", content: [{ type: "text", text: "hi" }] }] },
    });
    const r = await pollComplianceApi({ apiKey: CONTENT_KEY, tenantId: "t1", scanChatContent: true, fetcher });
    cap.restore();
    ok(r.chatsScanned === 1,
      `a chat that reappears (edited, so re-sorted ahead of the cursor) is scanned once (got ${r.chatsScanned})`);
  }

  // ── 8. THE PROPERTY THAT MAKES THIS SAFE: content is not persisted ──────
  {
    const cap = captureWrites();
    const SECRET = "AKIAIOSFODNN7EXAMPLE";
    const PROSE = "the launch is delayed until Q3 and the board is unhappy";
    const fetcher: Fetcher = async (url) => ({
      status: 200, headers: {},
      json: async () => /\/apps\/chats\?/.test(url)
        ? { data: [{ id: "claude_chat_x", name: "Deploy", updated_at: "2026-08-05T10:00:00Z",
                     user: { id: "u1", email_address: "mallory@corp.com" } }],
            has_more: false, first_id: "claude_chat_x", last_id: "claude_chat_x" }
        : { chat_messages: [
            { id: "m1", role: "user", content: [{ type: "text", text: `${PROSE}. key is ${SECRET}` }] },
            { id: "m2", role: "assistant", content: [{ type: "text", text: "understood" }] }] },
    });
    const r = await pollComplianceApi({ apiKey: CONTENT_KEY, tenantId: "t1", scanChatContent: true, fetcher });
    const written = JSON.stringify(cap.entries);
    cap.restore();

    ok(r.dlpFindings === 1, "the secret is detected");
    ok(!written.includes(SECRET),
      "the SECRET is never written to the log store — scanned in memory, then discarded");
    ok(!written.includes(PROSE),
      "…and neither is the conversation prose: a SIEM must not become a second copy of the corpus");
    ok(/dlp=aws_access_key/.test(written) && /dlpDirection=user/.test(written),
      "…but the verdict and its direction ARE written, so the alert is actionable");
    ok(/principal=mallory@corp\.com/.test(written), "…attributed to a person");
  }

  // ── 9. The read of compliance data is itself an event ───────────────────
  {
    const cap = captureWrites();
    const fetcher: Fetcher = async () => ({
      status: 200, headers: {},
      json: async () => ({ data: [activity("act_9", "compliance_api_accessed")], has_more: false,
                           first_id: "act_9", last_id: "act_9" }),
    });
    await pollComplianceApi({ apiKey: ADMIN_KEY, tenantId: "t1", fetcher });
    const written = JSON.stringify(cap.entries);
    cap.restore();
    ok(/compliance_api_accessed/.test(written) && /"level":"warn"/.test(written),
      "reading compliance data is ingested as a privileged action in its own right");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Compliance API poller: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ cursors are safe, delivery is deduped, content never lands.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
