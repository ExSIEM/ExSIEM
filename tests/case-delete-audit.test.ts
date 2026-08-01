/**
 * Deleting a case must emit a durable, queryable CASE_DELETED audit event recording
 * the destroyed forensic material (server/caseRoutes.ts DELETE + server/security.ts).
 *
 * A case delete is a HARD, irreversible removal of curated evidence + the entire
 * chain-of-custody activity timeline. Every sibling investigation-record delete
 * (offense/alert/ioc) emits an explicit domain deletion event that dual-writes to the
 * queryable security_audit_events trail; case delete emitted none beyond the generic
 * "DELETE 200" middleware line, so the destroyed evidence left no domain accountability
 * record. This adds CASE_DELETED (durable) and emits it with the evidence/activity
 * counts. (Scope: accountability only — the authz tier and hard-vs-soft delete are
 * unchanged, an intentional product choice.)
 *
 * (1) the event id is exported + durable; (2) source-invariant that the handler emits it.
 * Run: npx tsx tests/case-delete-audit.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

import { readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

async function main() {
  const { SecurityEvents } = await import("../server/security");

  ok((SecurityEvents as any).CASE_DELETED === "case_deleted", "SecurityEvents.CASE_DELETED is defined as 'case_deleted'");

  // The event must be in the durable dual-write set so it lands in the queryable
  // security_audit_events trail like offense_deleted (not just a winston line).
  const sec = read("server/security.ts");
  ok(/const DURABLE_AUDIT_EVENTS[\s\S]*?'case_deleted'[\s\S]*?\]\)/.test(sec),
    "'case_deleted' is in DURABLE_AUDIT_EVENTS (dual-writes to security_audit_events)");
  ok(/CASE_DELETED:\s*'case_deleted'/.test(sec), "the SecurityEvents map declares CASE_DELETED");

  // The delete handler must emit the event with the destroyed-material counts, computed
  // from the actual deletes (.returning()), not hardcoded.
  const cr = read("server/caseRoutes.ts");
  ok(/auditLog\(SecurityEvents\.CASE_DELETED,/.test(cr), "the DELETE /api/cases/:id handler emits auditLog(SecurityEvents.CASE_DELETED, …)");
  // The counts must be DERIVED from the rows actually destroyed, never hardcoded.
  // Two implementations satisfy that and both are acceptable:
  //   (a) delete … .returning() and count the returned rows, or
  //   (b) select the rows into a restorable snapshot first, delete, and count the
  //       snapshotted rows (the current recycle-bin implementation — the counts are
  //       the exact rows archived to case_deletions).
  // Assert the property, not one spelling of it, so improving the handler doesn't
  // fail a test that still holds.
  const countsFromReturning =
    /delete\(caseEvidence\)[\s\S]{0,160}\.returning\(\)/.test(cr) &&
    /delete\(caseActivities\)[\s\S]{0,160}\.returning\(\)/.test(cr);
  const countsFromSnapshot =
    /evidenceDeleted:\s*\w+\.length/.test(cr) && /activitiesDeleted:\s*\w+\.length/.test(cr);
  ok(countsFromReturning || countsFromSnapshot,
    "evidence + activity counts are derived from the rows actually destroyed, not hardcoded");
  // The emitted event must carry both counts — either as explicit keys or via the
  // shorthand of identically-named bindings.
  ok(/evidenceDeleted[,:]/.test(cr) && /activitiesDeleted[,:]/.test(cr),
    "the event records evidenceDeleted / activitiesDeleted counts");
  // The audit call must sit BEFORE the response (so a thrown response can't skip it) and
  // after the deletes (so counts reflect what was destroyed). The delete may run on the
  // db handle or inside a transaction (tx) — both are the same ordering guarantee.
  const auditIdx = cr.indexOf("auditLog(SecurityEvents.CASE_DELETED");
  const casesDelIdx = Math.max(cr.indexOf("db.delete(cases)"), cr.indexOf("tx.delete(cases)"));
  const respIdx = cr.indexOf('res.json({ message: "Case deleted"');
  ok(casesDelIdx >= 0 && auditIdx > casesDelIdx && respIdx > auditIdx, "audit event is emitted after the deletes and before the response");
  // The recycle-bin snapshot is the stronger guarantee the handler now makes: the
  // destroyed material is archived before it is deleted, so the delete is restorable.
  ok(/insert\(caseDeletions\)/.test(cr) && /db\.transaction\(/.test(cr),
    "evidence/activities are archived to case_deletions inside the same transaction as the delete");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Case-delete audit accountability: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Case deletion emits a durable CASE_DELETED event recording the destroyed evidence + chain-of-custody counts.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
