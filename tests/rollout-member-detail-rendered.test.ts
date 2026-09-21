/**
 * The Agents page shows each rollout member's `detail`.
 *
 * server/agentRollout.ts writes a member's `detail` column every time it has
 * something to say about that member: the dispatch retry line while an
 * enqueue keeps failing ("could not enqueue the update (attempt N of 3,
 * retrying next tick): …", dispatchRetryDetail), and the reason once a member
 * settles as failed, unreachable or skipped. GET /api/agents/rollouts/:id
 * returns it with every member. The page fetched only the list route, whose
 * rollup is counts — so an operator watching a canary saw "1 failed" and had
 * no way to read why without the database.
 *
 * This pins that the page (1) fetches the detail route for the rollout it
 * shows, (2) renders `member.detail` inside the rollout status card, in the
 * page's secondary-text style, and (3) that the field it renders is the one
 * the server actually writes.
 *
 * Run: npx tsx tests/rollout-member-detail-rendered.test.ts
 */

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.EXSIEM_OFFLINE ||= "true";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}

console.log("═══════════════════════════════════════════════════════════════");
console.log("  Rollout member detail reaches the Agents page");
console.log("═══════════════════════════════════════════════════════════════");

const page = read("client/src/pages/agents.tsx");
const routes = read("server/routes.ts");
const { dispatchRetryDetail, dispatchAttemptsOf } = await import("../server/agentRollout");

// ── The server writes it, the detail route returns it ──────────────────────
console.log("\n── ground truth: what the server puts in `detail` ──");
const retry = dispatchRetryDetail(2, "queue is full");
ok(/^could not enqueue the update \(attempt 2 of \d+, retrying next tick\): queue is full$/.test(retry),
  `dispatchRetryDetail writes the retry line an operator needs to read (${retry})`);
ok(dispatchAttemptsOf({ status: "pending", detail: retry }) === 2, "…which the engine itself parses back, so it is the member's `detail` column and nothing else");
const detailRoute = routes.slice(routes.indexOf('app.get("/api/agents/rollouts/:id"'), routes.indexOf('app.post("/api/agents/rollouts/:id/halt"'));
ok(detailRoute.length > 0 && /members: members\.map\(\(m: any\) => \(\{ \.\.\.m, agentName:/.test(detailRoute),
  "GET /api/agents/rollouts/:id returns every member row (detail included) with agentName resolved");
const listRoute = routes.slice(routes.indexOf('app.get("/api/agents/rollouts"'), routes.indexOf('app.get("/api/agents/rollouts/:id"'));
ok(!/members:/.test(listRoute) && /counts/.test(listRoute),
  "…while the list route returns only counts — so a page that reads the list alone cannot show a detail");

// ── The page fetches the detail route for the rollout it shows ─────────────
console.log("\n── the page fetches members ──");
ok(/interface AgentRolloutMember \{[\s\S]*?detail: string \| null;[\s\S]*?\}/.test(page),
  "agents.tsx types a rollout member with `detail: string | null`");
ok(/interface AgentRolloutMember \{[\s\S]*?agentName: string;[\s\S]*?wave: number;[\s\S]*?status: string;[\s\S]*?\}/.test(page),
  "…alongside agentName, wave and status");
ok(/useQuery<AgentRolloutDetail>\(\{\s*queryKey: \["\/api\/agents\/rollouts", shownRollout\?\.id \?\? ""\],\s*enabled: !!shownRollout,/.test(page),
  "the page queries /api/agents/rollouts/<id> for the rollout the status card shows, and only when there is one");
ok(/const shownRollout = activeRollout \?\? rollouts\.find\(\(r\) => r\.status === "halted"\) \?\? null;/.test(page),
  "…the running rollout, else the last halted one (a halted rollout's failed members are exactly the ones to read)");
ok(/refetchInterval: activeRollout \? 15_000 : false,/.test(page),
  "…re-polled while running, on the same cadence as the list");

// ── …and renders member.detail inside the rollout status card ──────────────
console.log("\n── the page renders member.detail ──");
const cardStart = page.indexOf('data-testid="card-rollout-status"');
const cardEnd = page.indexOf("</Card>", cardStart);
const card = cardStart >= 0 && cardEnd > cardStart ? page.slice(cardStart, cardEnd) : "";
ok(card.length > 0, "the rollout status card exists");
ok(/data-testid="table-rollout-members"/.test(card), "the card holds a members table");
ok(/shownRolloutDetail\.members\]/.test(card) && /\.map\(\(member\) =>/.test(card), "…one row per member of the fetched rollout");
ok(/\{member\.detail \?\? ""\}/.test(card), "…and each row renders member.detail (the retry line / failure reason)");
ok(/data-testid=\{`text-rollout-member-detail-\$\{member\.id\}`\}/.test(card), "…in a cell addressable per member (text-rollout-member-detail-<id>)");
const detailCell = card.slice(card.lastIndexOf("<td", card.indexOf("{member.detail ?? \"\"}")), card.indexOf("{member.detail ?? \"\"}"));
ok(/text-muted-foreground/.test(detailCell), "the detail cell uses the page's secondary-text style (text-muted-foreground)");
ok(/member\.status === "failed" \? "text-red-600 dark:text-red-400"/.test(detailCell), "…and the page's red for a failed member, as the halt reason above it does");
ok(/\{member\.agentName\}/.test(card) && /\{member\.status\}/.test(card), "the row also names the agent and its status, so the detail has a subject");
ok(/text-xs/.test(card.slice(card.indexOf('data-testid="table-rollout-members"'), card.indexOf("<tbody>"))),
  "the table is the page's compact text-xs table, as the live-query results table is");

console.log("\n═══════════════════════════════════════════════════════════════");
console.log(`  Rollout member detail: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════════════════");
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("✅ What the rollout engine writes about a member, the operator can read on the page.");
