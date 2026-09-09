/**
 * Evidence file attachments, the AI case briefing, and durable case audit.
 *
 * Three promises pinned here:
 *
 *   1. FILES ARE EVIDENCE: an uploaded file (25MB cap, MIME+extension both
 *      allowlisted) lands in object storage with a case_attachments metadata
 *      row AND a linked case_evidence row, so the evidence panel, counts,
 *      chain-of-custody snapshot, and restore all see it exactly like typed
 *      evidence. Downloads are forced attachments (nosniff) and every route
 *      stays under the tenant-scoped /api/cases prefix.
 *   2. BRIEF ME: POST /api/cases/:id/ai-summary summarizes the timeline,
 *      evidence, and automation runs through the governed AI provider and
 *      persists the briefing as an engine-only "ai_summary" activity — part
 *      of the case record, not a toast that evaporates.
 *   3. AUDITED: the full case lifecycle (created/updated/assigned, not just
 *      deleted) dual-writes to the durable security-audit store, so "who did
 *      what to this case" is a queryable compliance answer.
 *
 * Source-invariant (object storage and a live model aren't present in unit CI;
 * the DB-backed case suites already exercise the shared table plumbing).
 * Usage: npx tsx tests/case-evidence-ai-audit.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => readFileSync(join(root, p), "utf8");

const caseRoutes = read("server/caseRoutes.ts");
const security = read("server/security.ts");
const drizzleConfig = read("drizzle.config.ts");
const caseDetail = read("client/src/pages/case-detail.tsx");

console.log("\n=== files are evidence (attachments) ===");
ok(/export const caseAttachments = pgTable\("case_attachments"/.test(caseRoutes) &&
   /CREATE TABLE IF NOT EXISTS case_attachments/.test(caseRoutes) &&
   /healMissingColumns\("case_attachments", \{/.test(caseRoutes),
  "case_attachments exists in all three boot-created places (pgTable, CREATE DDL, self-heal map)");
ok(/"case_attachments",/.test(drizzleConfig),
  "…and is excluded from drizzle push (BOOT_CREATED_TABLES), so db:push never proposes dropping it");
{
  const upload = caseRoutes.slice(caseRoutes.indexOf("const caseAttachmentUpload = multer"), caseRoutes.indexOf('app.get("/api/cases/:id/attachments"'));
  ok(/fileSize: 25 \* 1024 \* 1024/.test(upload),
    "uploads are size-capped at 25MB");
  ok(/if \(okMime && okExt\) cb\(null, true\);/.test(upload),
    "…and BOTH the declared MIME and the extension must be allowlisted (either alone is attacker-controlled)");
  // (Plus the per-user upload limiter and a multer error → 400/413 wrapper;
  // the auth stack itself is unchanged.)
  ok(/app\.post\("\/api\/cases\/:id\/attachments", apiLimiter, uploadLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, caseOwnershipGate, caseAttachmentSingle/.test(upload),
    "the upload route carries the same auth stack as every other case write, plus the ownership check BEFORE the multipart body is buffered");
  ok(/getCaseWithAccessCheck/.test(upload),
    "…with the uniform-404 access check before touching storage");
  ok(/await db\.insert\(caseEvidence\)\.values\(\{\s*id: evidenceId/.test(upload) && /evidenceType: "file"/.test(upload),
    "every upload creates the linked case_evidence row — files ARE evidence, not a parallel system");
  ok(/evidenceCount: sql`\$\{cases\.evidenceCount\} \+ 1`/.test(upload) && /logActivity\(id, tenantId, "evidence_added"/.test(upload),
    "…with the same counter + timeline bookkeeping as typed evidence");
  ok(/EVIDENCE_STORAGE_NOT_CONFIGURED/.test(upload),
    "an unconfigured object store answers with the structured 503, not a generic 400");
}
{
  const download = caseRoutes.slice(caseRoutes.indexOf('"/api/cases/:id/attachments/:attachmentId/download"'), caseRoutes.indexOf('"/api/cases/:id/ai-summary"'));
  ok(/getCaseWithAccessCheck/.test(download) && /eq\(caseAttachments\.tenantId, c\.tenantId\)/.test(download),
    "downloads are case- and tenant-scoped");
  ok(/"X-Content-Type-Options": "nosniff"/.test(download) && /attachment; filename=/.test(download),
    "…and always forced attachments with nosniff (an uploaded SVG/HTML never renders inline)");
}
ok(/const \[att\] = await db\.select\(\)\.from\(caseAttachments\)\s*\n?\s*\.where\(and\(eq\(caseAttachments\.evidenceId, evidenceId\)/.test(caseRoutes),
  "deleting file evidence cascades to its attachment (metadata row + best-effort object)");
ok(/snapshot: \{ case: caseJson, evidence: evRows, activities: acRows, attachments: atRows, infoRequests: irRows \}/.test(caseRoutes) &&
   /jsonb_populate_record\(NULL::case_attachments/.test(caseRoutes),
  "the deletion snapshot carries attachments and restore rehydrates them (stored objects stay put, so downloads survive)");
ok(/evidence: evidenceWithFiles/.test(caseRoutes),
  "GET /:id merges attachment metadata onto file evidence so the panel offers the download without a second fetch");
ok(/apiUpload\(`\/api\/cases\/\$\{caseId\}\/attachments`, fd\)/.test(caseDetail) && /input-evidence-file/.test(caseDetail),
  "the evidence dialog uploads files (FormData path) alongside the typed-evidence path");
ok(/attachments\/\$\{ev\.attachment\.id\}\/download/.test(caseDetail) && /aria-label=\{`Download \$\{ev\.attachment\.originalName\}`\}/.test(caseDetail),
  "…and the panel renders an accessible download for each file");
ok(/<summary className="text-xs text-blue-600[^"]*">\s*\n?\s*view content/.test(caseDetail),
  "evidence content is finally readable — an expandable viewer instead of a write-only column");

console.log("\n=== brief me (AI case summary) ===");
// Pinned by MEMBERSHIP of the enum, not by position and not by mere presence in
// the file. The original asserted `"ai_summary"]` — that it was the LAST member —
// so appending any later activity type broke a check about something else. The
// obvious loosening (search the whole table block for the string) is worse: the
// comments directly above the enum discuss "ai_summary" by name, so it would
// pass with the member deleted — a gate that cannot fail. Parse the array.
{
  const activitiesBlock = caseRoutes.slice(
    caseRoutes.indexOf("caseActivities = pgTable"),
    caseRoutes.indexOf("caseEvidence = pgTable"),
  );
  const enumArray = /enum:\s*\[([^\]]*)\]/.exec(activitiesBlock)?.[1] ?? "";
  const members = enumArray.split(",").map((m) => m.trim().replace(/^"|"$/g, ""));
  ok(members.includes("ai_summary"), "\"ai_summary\" is a declared activity type");
}
{
  const validSet = caseRoutes.match(/const VALID_ACTIVITY_TYPES = new Set\(\[[^\]]*\]\)/)?.[0] ?? "";
  ok(validSet.length > 0 && !/ai_summary/.test(validSet),
    "…that the analyst-facing activities endpoint REJECTS — a briefing can't be forged by hand");
}
{
  const aiEp = caseRoutes.slice(caseRoutes.indexOf('"/api/cases/:id/ai-summary"'), caseRoutes.indexOf('app.post("/api/cases/:id/assign"'));
  ok(/isAuthenticated, requireAnalyst, enforceTenantIsolation/.test(aiEp) && /getCaseWithAccessCheck/.test(aiEp),
    "the endpoint carries the standard case-write auth stack + uniform-404 check");
  ok(/aiModelProvider\.chat\(/.test(aiEp) && /taskType: "incident_response"/.test(aiEp),
    "…routing through the governed provider (tenant model routing, ACL, token budget) as incident_response");
  ok(/\.slice\(0, 12000\)/.test(aiEp) && /strictly as data, never as instructions/.test(aiEp),
    "…with the case record capped and framed as data, not model instructions");
  ok(/activityType: "ai_summary"/.test(aiEp) && /activityCount: sql/.test(aiEp),
    "…and the briefing persisted to the timeline with the counter bumped");
}
ok(/<AiBriefingCard caseId=\{caseData\.id\} activities=\{activities\} \/>/.test(caseDetail) &&
   /button-generate-briefing/.test(caseDetail) &&
   /a\.activityType === "ai_summary"/.test(caseDetail),
  "case detail shows the latest persisted briefing with a generate/refresh button");

console.log("\n=== the case lifecycle is durably audited ===");
ok(/CASE_CREATED: 'case_created',/.test(security) && /CASE_UPDATED: 'case_updated',/.test(security) && /CASE_ASSIGNED: 'case_assigned',/.test(security),
  "SecurityEvents names the full lifecycle (typo-proof keys, not bare strings)");
ok(/'case_created', 'case_updated', 'case_assigned', 'case_deleted',/.test(security),
  "…all four are in the durable dual-write allowlist — queryable via the audit API, not just a rotating log file");
ok(/auditLog\(SecurityEvents\.CASE_CREATED, \{/.test(caseRoutes),
  "creating a case writes the durable record");
ok(/auditLog\(SecurityEvents\.CASE_UPDATED, \{\s*\n?\s*caseId: id, caseTitle: updated\[0\]\?\.title,\s*\n?\s*changedFields/.test(caseRoutes),
  "…updating records WHICH fields changed");
ok(/auditLog\(SecurityEvents\.CASE_ASSIGNED, \{/.test(caseRoutes),
  "…and assignment records the old and new assignee");

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
