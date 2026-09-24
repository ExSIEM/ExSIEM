/**
 * Tuning starts from the object, and says what it would cost before it exists.
 *
 * WHAT THIS REPRODUCES. server/suppressionEngine.ts already worked — it is
 * consulted before an alert is created, so a suppressed pattern never becomes
 * an alert, an offense or a case. What did not exist was any way to reach it
 * from an investigation. Tuning meant leaving the case, opening the Suppression
 * Rules page, and retyping a field, an operator and a value from memory. So the
 * analyst who KNEW a pattern was noise was the one with no spare five minutes,
 * and nothing on an offense or a case offered to help.
 *
 * AND NO RULE EVER SAID WHAT IT WOULD SILENCE. A suppression rule is a decision
 * to stop seeing something, taken in thirty seconds by someone looking at one
 * event. The number that makes that decision safe — how much live work would
 * not exist — was never in front of anyone.
 *
 * THE CHECK THAT MATTERS MOST is section 2: the blast radius is measured
 * against real rows, the case being tuned FROM is excluded from it (it is
 * always hit, so counting it makes every proposal read "1 affected" and the
 * number stops carrying information), and a DIFFERENT open case resting on the
 * same events is counted and named.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-tuning.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

if (!requireLiveDb("case tuning")) process.exit(0);

const T = "tuning-" + randomUUID().slice(0, 8);
const OTHER = "tuning-x-" + randomUUID().slice(0, 8);

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { ensureCaseTables } = await import("../server/caseRoutes");
  const { proposeTuning, messageSkeleton, SAMPLE_WINDOW_DAYS } = await import("../server/tuning");
  const { shouldSuppress, buildSuppressionAlert, isSuppressionField } = await import("../server/suppressionEngine");
  await ensureCaseTables();

  const off = randomUUID(), noisyCase = randomUUID(), siblingCase = randomUUID();
  const barelyCase = randomUUID(), otherOff = randomUUID(), otherCase = randomUUID();
  const primaryLog = randomUUID();

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, 'tune', 't@test'), (${OTHER}, 'tune-x', 'x@test') ON CONFLICT (id) DO NOTHING`);

  // 40 identical-shaped events, the fixture a real tuning decision is made on.
  const mk = async (tenant: string, id: string, i: number) =>
    db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, destination_ip, category, "user", action, port, protocol, threat_score)
      VALUES (${id}, ${tenant}, NOW() - (${i} * INTERVAL '1 hour'), 'sshd', 'error',
        ${`Failed password for svc_backup from 192.0.2.45 port ${4000 + i} ssh2`},
        '192.0.2.45', '10.0.0.7', 'authentication', 'svc_backup', 'login_failed', 22, 'tcp', 30)`);
  await mk(T, primaryLog, 0);
  const sibling: string[] = [];
  for (let i = 1; i < 40; i++) { const id = randomUUID(); sibling.push(id); await mk(T, id, i); }
  const otherLog = randomUUID();
  await mk(OTHER, otherLog, 0);          // the same shape, another tenant

  await db.execute(sql`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, ioc_count, log_count)
    VALUES (${off}, ${T}, 'SSH brute force', 'd', 'high', 'open', 'authentication', 'sshd', 70, 0, 40),
           (${otherOff}, ${OTHER}, 'Their brute force', 'd', 'high', 'open', 'authentication', 'sshd', 70, 0, 1)`);
  await db.execute(sql`INSERT INTO log_offense_mapping (id, log_id, offense_id, relevance, confidence)
    VALUES (${randomUUID()}, ${primaryLog}, ${off}, 'primary', 90),
           (${randomUUID()}, ${sibling[0]}, ${off}, 'supporting', 50),
           (${randomUUID()}, ${otherLog}, ${otherOff}, 'primary', 90)`);
  await db.execute(sql`INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, offense_id)
    VALUES (${noisyCase}, ${T}, 'Nightly backup logon noise', 'd', 'open', 'medium', 'medium', 'authentication', ${off}),
           (${barelyCase}, ${T}, 'Case with no offense', 'd', 'open', 'low', 'low', 'misc', NULL),
           (${otherCase}, ${OTHER}, 'Their case', 'd', 'open', 'high', 'high', 'authentication', ${otherOff})`);

  console.log("\n=== 1. proposals come from the object, and each one actually stops it ===");
  const fromCase = await proposeTuning(T, { kind: "case", id: noisyCase });
  {
    ok(fromCase.unavailable === null && fromCase.proposals.length > 0,
      `a case with a linked offense yields proposals  [${fromCase.proposals.length}]`);
    ok(fromCase.event?.logId === primaryLog,
      "…built from the offense's PRIMARY event, not an arbitrary mapped one");
    ok(/offense/.test(fromCase.event?.via ?? ""), `…and it says where it came from  [${fromCase.event?.via}]`);
    ok(fromCase.sampleWindowDays === SAMPLE_WINDOW_DAYS,
      `every result carries the window its numbers were measured over  [${fromCase.sampleWindowDays}d]`);

    // Rule 1, checked through the REAL matcher rather than a re-implementation.
    const evt = buildSuppressionAlert({
      message: "Failed password for svc_backup from 192.0.2.45 port 4000 ssh2",
      sourceIp: "192.0.2.45", destinationIp: "10.0.0.7", category: "authentication",
      source: "sshd", level: "error", user: "svc_backup", port: 22, protocol: "tcp",
      action: "login_failed", threatScore: 30,
    });
    const misses = fromCase.proposals.filter((p) => !shouldSuppress(evt, [{
      id: "x", name: "x", description: "", tenantId: T, conditions: p.conditions as any,
      suppressDurationMinutes: 0, reason: "", createdBy: "", hitCount: 0, isActive: true, createdAt: new Date(),
    } as any]).suppressed);
    ok(misses.length === 0,
      `every proposal would have stopped the event it was built from${misses.length ? ": " + misses.map((m) => m.key).join(", ") : ""}`);
    // HONESTLY: every candidate is built from this event's own values, so that
    // assertion is an invariant the current candidate set cannot violate — it
    // documents the rule, it does not enforce it. What enforces it is the
    // guard in the module, pinned in section 6, and removing that guard is what
    // turns this gate red.
    ok(fromCase.proposals.length >= 4,
      `…across a candidate set wide enough for the invariant to mean something  [${fromCase.proposals.length}]`);

    const badField = fromCase.proposals.flatMap((p) => p.conditions).filter((c) => !isSuppressionField(c.field));
    ok(badField.length === 0,
      `no proposal names a field the matcher cannot read${badField.length ? ": " + badField.map((c) => c.field).join(", ") : ""}`);
    ok(fromCase.proposals.every((p) => p.title.length > 3 && p.rationale.length > 20),
      "each one is named and says why you would pick it over the others");
  }

  console.log("\n=== 2. the blast radius is real, and excludes the case you are on ===");
  {
    const src = fromCase.proposals.find((p) => p.key === "src")!;
    ok(src !== undefined && src.matchedEvents === 40,
      `a source-IP rule reports the events it would have matched  [${src?.matchedEvents}]`);
    ok(src.affectedOpenCases === 0,
      `…and does NOT count the case being tuned from, which is always hit  [${src.affectedOpenCases}]`);
    ok(src.risk === "narrow", `…so it reads narrow rather than permanently broad  [${src.risk}]`);

    // A DIFFERENT open case resting on the same events is the cost that matters.
    await db.execute(sql`INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, offense_id)
      VALUES (${siblingCase}, ${T}, 'Live intrusion on the same host', 'd', 'open', 'critical', 'critical', 'intrusion', ${off})`);
    const after = await proposeTuning(T, { kind: "case", id: noisyCase });
    const src2 = after.proposals.find((p) => p.key === "src")!;
    ok(src2.affectedOpenCases === 1,
      `another open case on the same events IS counted  [${src2.affectedOpenCases}]`);
    ok(src2.affectedCaseTitles.includes("Live intrusion on the same host"),
      `…and named, so the cost is legible rather than numeric  [${src2.affectedCaseTitles.join(", ")}]`);
    ok(src2.risk === "broad" && /OTHER open case/.test(src2.caveat ?? ""),
      `…which flips the proposal to broad with the reason attached  [${src2.risk}]`);

    // From the OFFENSE, the case sitting on it is other work and must count.
    const fromOffense = await proposeTuning(T, { kind: "offense", id: off });
    const osrc = fromOffense.proposals.find((p) => p.key === "src")!;
    ok(osrc.affectedOpenCases === 2,
      `tuning from the offense counts every case that rests on it  [${osrc.affectedOpenCases}]`);
    await db.execute(sql`DELETE FROM cases WHERE id = ${siblingCase}`);
  }

  console.log("\n=== 3. matching nothing is a warning, not a reassurance ===");
  {
    const quiet = randomUUID(), quietOff = randomUUID(), quietCase = randomUUID();
    await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, category, "user", action)
      VALUES (${quiet}, ${T}, NOW() - INTERVAL '400 days', 'sshd', 'error', 'Failed password for ghost from 198.51.100.9 port 1 ssh2', '198.51.100.9', 'authentication', 'ghost', 'login_failed')`);
    await db.execute(sql`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
      VALUES (${quietOff}, ${T}, 'Old', 'd', 'low', 'open', 'authentication', 'sshd', 10)`);
    await db.execute(sql`INSERT INTO log_offense_mapping (id, log_id, offense_id, relevance) VALUES (${randomUUID()}, ${quiet}, ${quietOff}, 'primary')`);
    await db.execute(sql`INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, offense_id)
      VALUES (${quietCase}, ${T}, 'Ancient', 'd', 'open', 'low', 'low', 'authentication', ${quietOff})`);

    const stale = await proposeTuning(T, { kind: "case", id: quietCase });
    const inert = stale.proposals.filter((p) => p.risk === "inert");
    ok(inert.length > 0, `a rule matching nothing in the window is offered as INERT  [${inert.length} of ${stale.proposals.length}]`);
    ok(inert.every((p) => /inert, not safe/.test(p.caveat ?? "")),
      "…and says so plainly, because zero is usually an empty field rather than a safe rule");
    ok(inert.every((p) => p.matchedEvents === 0), "…with the count shown as zero rather than hidden");

    await db.execute(sql`DELETE FROM cases WHERE id = ${quietCase}`);
    await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id = ${quietOff}`);
    await db.execute(sql`DELETE FROM offenses WHERE id = ${quietOff}`);
    await db.execute(sql`DELETE FROM security_logs WHERE id = ${quiet}`);
  }

  console.log("\n=== 4. it does not reach another tenant, or invent an event ===");
  {
    const src = fromCase.proposals.find((p) => p.key === "src")!;
    ok(src.matchedEvents === 40,
      `the other tenant's identical event is NOT in the count  [${src.matchedEvents}, not 41]`);
    const theirs = await proposeTuning(OTHER, { kind: "case", id: otherCase });
    const tsrc = theirs.proposals.find((p) => p.key === "src")!;
    ok(tsrc.matchedEvents === 1, `…and that tenant counts only its own  [${tsrc.matchedEvents}]`);
    ok(theirs.proposals.every((p) => p.affectedOpenCases === 0), "…including the case count");

    // A case with no offense has no event behind it. Building a rule from its
    // TITLE would produce something that matches nothing and looks configured.
    const noOffense = await proposeTuning(T, { kind: "case", id: barelyCase });
    ok(noOffense.proposals.length === 0 && /no linked offense/.test(noOffense.unavailable ?? ""),
      `a case with no offense proposes NOTHING and says why  [${(noOffense.unavailable ?? "").slice(0, 48)}…]`);
    const missing = await proposeTuning(T, { kind: "case", id: randomUUID() });
    ok(/does not exist/.test(missing.unavailable ?? ""), "…and an absent case says that instead");
  }

  console.log("\n=== 5. the message skeleton is a pattern, not one line ===");
  {
    ok(messageSkeleton("Failed password for svc_backup from 192.0.2.45 port 51234 ssh2") === "Failed password for svc_backup",
      `addresses, ports and numbers are dropped  [${messageSkeleton("Failed password for svc_backup from 192.0.2.45 port 51234 ssh2")}]`);
    ok(messageSkeleton("192.0.2.45 4000 51234") === null,
      "a message with no stable words yields no skeleton rather than a meaningless one");
    ok(messageSkeleton("ok") === null, "…and neither does one too short to identify anything");
  }

  console.log("\n=== 6. it proposes; it never creates ===");
  {
    const tuning = stripComments(read("server/tuning.ts"));
    ok(!/INSERT INTO suppression_rules|createSuppressionRule/.test(tuning),
      "the proposal module writes no rule of its own");
    ok(/shouldSuppress\(event\.fields/.test(tuning) && /if \(!suppressed\) continue;/.test(tuning),
      "…and DROPS a candidate the real matcher does not fire on, rather than only asking it");

    const caseRoutes = stripComments(read("server/caseRoutes.ts"));
    ok(/app\.post\("\/api\/cases\/:id\/tuning-proposals", isAuthenticated, requireAnalyst, enforceTenantIsolation/.test(caseRoutes),
      "the case route exists and is analyst-gated and tenant-scoped");
    // The issue-level twin lives in its own module — the module-size ratchet
    // asks for a bounded module rather than another twenty lines in a
    // 7,000-line route file. Pinned where it LIVES, plus the one line that
    // wires it, so moving it again fails for the right reason.
    const tuneRoutes = stripComments(read("server/tuningRoutes.ts"));
    ok(/router\.post\("\/offenses\/:id\/tuning-proposals", isAuthenticated, requireAnalyst, enforceTenantIsolation/.test(tuneRoutes),
      "…and so does the issue-level route on the offense");
    ok(/SELECT id FROM offenses WHERE id = \$\{req\.params\.id\} AND tenant_id = \$\{tenantId\}/.test(tuneRoutes)
       && /own\.rows\.length === 0\) return res\.status\(404\)/.test(tuneRoutes),
      "…which checks the offense is this tenant's AND refuses when it is not — a proposal names the event's field values");
    const siem = stripComments(read("server/routes/productionSiem.ts"));
    ok(/registerTuningRoutes\(router\);/.test(siem), "…and it is actually mounted");
    ok(/router\.post\("\/suppression-rules", isAuthenticated, requireContentDev/.test(siem),
      "creating a rule still needs a content developer — one write path, one audit trail");

    const dialog = stripComments(read("client/src/components/TuneDialog.tsx"));
    ok(/data-testid=\{`tune-radius-\$\{p\.key\}`\}/.test(dialog) && /sampleWindowDays/.test(dialog),
      "the dialog prints the blast radius WITH its window");
    ok(/other open case/.test(dialog), "…and the other-open-cases cost beside it");
    ok(/data-testid=\{`tune-caveat-\$\{p\.key\}`\}/.test(dialog), "…and each caveat verbatim from the server");
    ok(/\/api\/siem\/suppression-rules/.test(dialog) && /403/.test(dialog),
      "…and handles the role boundary by offering the proposal to hand over, not a raw 403");

    const detail = stripComments(read("client/src/pages/case-detail.tsx"));
    ok(/data-testid="button-tune-case"/.test(detail) && /<TuneDialog/.test(detail),
      "the case page offers it from Quick Actions, where the decision is made");
  }

  console.log("\n=== 7. both entry points reach a real route, and every open is measured fresh ===");
  {
    // GROUND TRUTH, NOT A SPELLING. tests/fixtures/route-inventory.json is
    // regenerated from the live Express stack, so the URL the client builds is
    // checked against the route table rather than against another copy of
    // itself. This is the check the issue-level button needed: its route is
    // mounted at /api/siem because the router holding it is, and a client that
    // reached for the obvious /api/offenses/:id/tuning-proposals would compile,
    // typecheck, render, and 404 on every click.
    const inventory: string[] = JSON.parse(read("tests/fixtures/route-inventory.json")).lines;
    const posts = new Set(inventory.filter((l) => / POST /.test(l)).map((l) => l.split(" ")[2]));

    const pages: Array<[string, string]> = [
      ["client/src/pages/case-detail.tsx", "button-tune-case"],
      ["client/src/pages/offense-detail.tsx", "button-tune-offense"],
    ];
    const labels: string[] = [];
    for (const [file, testid] of pages) {
      const src = stripComments(read(file));
      ok(new RegExp(`data-testid="${testid}"`).test(src) && /<TuneDialog[\s/>]/.test(src),
        `${file.split("/").pop()} opens the tuning dialog from its own action row  [${testid}]`);
      const url = /proposalsUrl=\{`([^`]+)`\}/.exec(src)?.[1] ?? "";
      const normalised = url.replace(/\$\{[^}]*\}/g, ":id");
      ok(posts.has(normalised),
        `…at a POST route the server actually serves  [${normalised || "no proposalsUrl found"}]`);
      labels.push(/originLabel=\{`([^`$]*)/.exec(src)?.[1] ?? "");
    }
    ok(labels.every(Boolean) && new Set(labels).size === labels.length,
      `each entry point names its own object in the rule it creates  [${labels.join(" | ")}]`);

    // THE DIALOG IS REBUILT ON EVERY OPEN. It used to fetch in the render body
    // behind `if (open && !data && !loading)` and reset in Radix's
    // onOpenChange — which fires for Escape, the overlay and a DialogClose, and
    // NOT when the parent sets open={false}. Cancel does exactly that, and so
    // does the success handler. So the state outlived the close and the guard
    // then refused to reload: the next open showed counts measured against rows
    // that had since moved, with the previous choice still selected and the
    // Create button live.
    const dialog = stripComments(read("client/src/components/TuneDialog.tsx"));
    const effect = /useEffect\(\(\) => \{([\s\S]*?)\n  \}, \[([^\]]*)\]\);/.exec(dialog);
    const deps = effect?.[2] ?? "";
    const body = effect?.[1] ?? "";
    ok(effect !== null && /\bopen\b/.test(deps) && /\bproposalsUrl\b/.test(deps),
      `the proposals are fetched from an effect keyed on the open and on the object  [${deps.trim() || "no effect"}]`);
    ok(/if \(!open\)/.test(body) && /setData\(null\)/.test(body),
      "…which drops the previous proposal set on close, since the parent closing it fires no onOpenChange");
    ok(/setChosen\(null\)/.test(body) && /setReason\(""\)/.test(body),
      "…along with the selection and the justification, which belonged to the last object");
    // Not `!/!data/` — that pinned ONE spelling, and `if (data) return;`
    // reintroduced the whole defect while the gate stayed green. What must hold
    // is that nothing short-circuits between the close branch and the request.
    const fetchAt = body.indexOf("apiJson");
    const closeReturn = body.indexOf("return;");
    const between = fetchAt > 0 && closeReturn >= 0 && closeReturn < fetchAt
      ? body.slice(closeReturn + "return;".length, fetchAt) : "return";
    ok(!/\breturn\b/.test(between),
      "…and once it is open nothing short-circuits before the request, so every open is measured again");
    // Every continuation, not "the word appears somewhere": deleting the guard
    // on .then() alone is the whole bug, and left the first version of this
    // assertion green because .catch() and .finally() still carried theirs.
    const continuations = body.split(/\.(?=then\(|catch\(|finally\()/).slice(1);
    const guarded = continuations.filter((c) => /!cancelled/.test(c)).length;
    ok(/let cancelled = false/.test(body) && continuations.length === 3 && guarded === 3,
      `…and an answer arriving after the close lands nowhere — every continuation checks  [${guarded} of ${continuations.length} guarded]`);
  }

  console.log("\n=== 8. nothing leaked ===");
  await db.execute(sql`DELETE FROM cases WHERE tenant_id IN (${T}, ${OTHER})`);
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id IN (${off}, ${otherOff})`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id IN (${T}, ${OTHER})`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id IN (${T}, ${OTHER})`);
  await db.execute(sql`DELETE FROM tenants WHERE id IN (${T}, ${OTHER})`);
  {
    const r = (await db.execute(sql`SELECT
      (SELECT count(*)::int FROM cases WHERE tenant_id IN (${T}, ${OTHER})) AS c,
      (SELECT count(*)::int FROM security_logs WHERE tenant_id IN (${T}, ${OTHER})) AS l`)).rows[0] as any;
    ok(r.c === 0 && r.l === 0, `the scratch tenants are gone  [cases ${r.c}, logs ${r.l}]`);
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} case-tuning: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch(async (e) => {
  console.error(e);
  try {
    const { db } = await import("../server/db");
    const { sql } = await import("drizzle-orm");
    await db.execute(sql`DELETE FROM cases WHERE tenant_id IN (${T}, ${OTHER})`);
    await db.execute(sql`DELETE FROM log_offense_mapping WHERE log_id IN (SELECT id FROM security_logs WHERE tenant_id IN (${T}, ${OTHER}))`);
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id IN (${T}, ${OTHER})`);
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id IN (${T}, ${OTHER})`);
    await db.execute(sql`DELETE FROM tenants WHERE id IN (${T}, ${OTHER})`);
  } catch { /* best effort */ }
  process.exit(1);
});
