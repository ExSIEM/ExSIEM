/**
 * POST /api/ai-models must not log custom auth headers in cleartext (server/routes/aiModels.ts).
 *
 * The handler logged the request body (minus apiKey) as winston metadata, which the
 * logger serializes verbatim into the persisted log line. `headers` is the model's
 * custom outbound-auth object and routinely carries live credentials (Authorization /
 * X-Api-Key / bearer tokens under operator-chosen names) — the exact reason the RESPONSE
 * masks it via maskModel/maskModelHeaders. The log line masked apiKey but forgot
 * headers, leaking per-tenant gateway/provider secrets to anyone with log access. Fix:
 * redact headers before logging too, reusing maskModelHeaders.
 *
 * Pure - no DB. Run: npx tsx tests/ai-model-create-header-log-redaction.test.ts
 */
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

// Faithful replica of the handler's maskModelHeaders (routes.ts ~7561) to demonstrate
// the security property the fix relies on.
const AI_MODEL_MASK = "***hidden***";
const maskModelHeaders = (h: any) =>
  h && typeof h === "object" && !Array.isArray(h)
    ? Object.fromEntries(Object.entries(h).map(([k, v]) => [k, v != null && v !== "" ? AI_MODEL_MASK : v]))
    : h;

function main() {
  // ── the masking hides a real secret ──
  const masked = maskModelHeaders({ Authorization: "Bearer sk-live-LEAKTOKEN123", "X-Api-Key": "gw-secret" });
  ok(masked.Authorization === AI_MODEL_MASK, "a Bearer token header value is masked to ***hidden***");
  ok(masked["X-Api-Key"] === AI_MODEL_MASK, "an X-Api-Key header value is masked");
  ok(JSON.stringify(masked).indexOf("LEAKTOKEN123") === -1, "the raw secret does not survive masking");

  // ── source invariant (revert-gate): the create log line redacts headers ──
  // The route corpus: POST /api/ai-models moved to server/routes/aiModels.ts in
  // the split, and a read of routes.ts alone found no "Creating AI model" call.
  const src = readRouteSource();
  const anchor = src.indexOf('routeLog.info("Creating AI model"');
  ok(anchor > 0, "found the 'Creating AI model' log call");
  const around = src.slice(Math.max(0, anchor - 300), anchor + 200);

  ok(/headers: maskModelHeaders\(req\.body\.headers\)/.test(around),
    "the log metadata masks headers via maskModelHeaders(req.body.headers)");
  ok(/headers: _rawHeaders/.test(around) || /headers:\s*_\w+/.test(around),
    "the raw headers are destructured OUT of loggableBody (not spread into the log verbatim)");
  ok(!/routeLog\.info\("Creating AI model", loggableBody\);/.test(src),
    "the old raw-body log form (headers unmasked) is gone");

  console.log("");
  console.log("  AI-model create header-log redaction: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - AI-model creation masks custom auth headers before logging; no cleartext credential in the log sink.");
  process.exit(0);
}

main();
