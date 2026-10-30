/**
 * V73-AI-002 — offense AI summary provenance must be server-resolved, never
 * caller-controlled.
 *
 * External v73 validation, reproduced live: the offense-summary handler
 * resolved and invoked the tenant's real active model, then reported the
 * caller's `aiModel` request field (default "gpt-5") as the model identity in
 * BOTH the HTTP response and the audit records. A control request that sent
 * `aiModel: "unrelated-client-label-v73"` got that unrelated string echoed
 * back on a genuine model result. Model governance, cost attribution, and
 * incident reproducibility all read a label the caller invented.
 *
 * These are source-contract pins on the handler (the model branch needs a
 * live provider to exercise end-to-end): the caller field must not exist as
 * a provenance source, a single frozen `resolvedModel` must feed response
 * and audit, and the template branch must identify itself as template with
 * no model label.
 *
 * Run: npx tsx tests/v73-ai-summary-provenance.test.ts
 */
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readRouteSource();
const start = src.indexOf('app.post("/api/offenses/:offenseId/ai-summary"');
const end = src.indexOf('app.post("/api/offenses/:id/investigate"', start);
const handler = src.slice(start, end);
ok(start > 0 && end > start && handler.length > 1000, "ai-summary handler located");

console.log("\n=== the caller cannot name the model ===");
ok(!/aiModel\s*=\s*["']gpt-5["']/.test(src),
  'the defect signature — destructuring aiModel = "gpt-5" from req.body — is gone from routes.ts');
ok(!/\baiModel\b/.test(handler.match(/const\s*\{[^}]*\}\s*=\s*req\.body/)?.[0] ?? ""),
  "the handler's req.body destructure no longer extracts aiModel");
ok(!/aiModel:\s*aiModel\b/.test(handler),
  "the response never echoes the request's aiModel value");

console.log("\n=== one frozen server-resolved identity feeds everything ===");
ok(/const resolvedModel = activeModel/.test(handler),
  "resolvedModel is built from the resolved activeModel");
ok(!/resolvedModel\s*=[^=]/.test(handler.split("const resolvedModel")[1]?.slice(20) ?? "x="),
  "…and never reassigned afterward");
ok(/model:\s*generatedBy === "model" \? resolvedModel : null/.test(handler),
  "the response's model field is resolvedModel on the model branch and null otherwise");
ok(/aiModel:\s*generatedBy === "model" \? resolvedModel!\.runtimeName : "template"/.test(handler),
  "the deprecated aiModel compatibility field is derived from resolvedModel, never the request");

console.log("\n=== audit records carry execution provenance ===");
const auditBlocks = handler.match(/auditLog\(SecurityEvents\.AI_SEARCH_QUERY,\s*\{[\s\S]*?\}, req\)/g) ?? [];
ok(auditBlocks.length >= 2, `both audit call sites found (cache hit + generation; got ${auditBlocks.length})`);
for (const block of auditBlocks) {
  ok(!/\baiModel\b/.test(block), "audit record does not carry the caller-controlled aiModel field");
  ok(/model:/.test(block), "…and does carry a server-resolved model identity");
}

console.log("\n=== the template branch never claims a model ===");
// The template builder moved out of the route corpus into
// server/offenseSummaryTemplate.ts (module size ratchet); read it where it lives,
// and read the WHOLE function rather than a fixed 3,000 characters a comment
// can push the provenance fields past.
const tmplSrc = src.includes("function generateOffenseTemplate") ? src : readFileSync(join(ROOT, "server/offenseSummaryTemplate.ts"), "utf8");
const tmplStart = tmplSrc.indexOf("function generateOffenseTemplate");
const tmplEnd = tmplSrc.indexOf("\n}\n", tmplStart);
const tmpl = tmplStart < 0 ? "" : tmplSrc.slice(tmplStart, tmplEnd < 0 ? undefined : tmplEnd + 3);
ok(tmplStart >= 0, "generateOffenseTemplate was found (route corpus or server/offenseSummaryTemplate.ts)");
ok(/generatedBy:\s*"template"/.test(tmpl) && /modelInvoked:\s*false/.test(tmpl),
  "generateOffenseTemplate self-identifies as template with modelInvoked:false");
ok(/generatedBy = aiResponse\.generatedBy === "model" \? "model" : "template"/.test(handler),
  "the handler derives generatedBy from the branch that actually produced the summary");

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
