/**
 * Upload fileFilters must require BOTH an allowed MIME AND an allowed extension
 * (routes.ts note-attachment + server/routes/shared.ts primary upload multer configs).
 *
 * The note-attachment upload fileFilter combined its MIME allowlist and extension
 * allowlist with `||` (OR), while the primary `upload` config uses `&&` (AND). Both
 * `file.mimetype` and `file.originalname` are attacker-controlled multipart labels, so
 * an OR made the allowlist non-functional: a part declaring an allowed MIME
 * (`image/png`) could carry any extension (`payload.html`) — and vice-versa — and the
 * file was stored in the tenant evidence store anyway. This locks BOTH fileFilters to
 * the AND form so the type/extension policy actually holds.
 *
 * Source-invariant: the fileFilter is inline multer config (not behaviorally isolable),
 * and the property under test is the boolean combinator.
 * Run: npx tsx tests/attachment-filefilter-and.test.ts
 */
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

// Line-comment-only strip so the fix's own explanatory comment can't satisfy/─break a match.
const strip = (s: string) => s.replace(/(^|[^:])\/\/[^\n]*/g, "$1").replace(/\/\*[\s\S]*?\*\//g, "");

function main() {
  // The route corpus: the primary `upload` multer config (hasValidExtension &&
  // hasAcceptableMime) moved to server/routes/shared.ts in the split; the
  // note-attachment one is still in routes.ts. A read of routes.ts alone
  // reported the primary AND as "found 0" while it was intact.
  const rt = strip(readRouteSource());

  // No fileFilter may OR the two allowlist checks (that defeats the allowlist).
  // The primary upload filter was reworked in 2.751.0 to accept real-world CSV
  // MIME variants and now names its checks hasValidExtension/hasAcceptableMime;
  // the invariant under test is the AND combinator, not the identifier names.
  ok(!/hasValidMimeType\s*\|\|\s*hasValidExtension/.test(rt),
    "the note-attachment fileFilter does not OR its allowlists");
  ok(!/hasValidExtension\s*\|\|\s*hasAcceptableMime/.test(rt)
     && !/hasAcceptableMime\s*\|\|\s*hasValidExtension/.test(rt),
    "the primary upload fileFilter does not OR its allowlists");

  // Both fileFilters (primary upload + note-attachment) must AND them.
  const noteAnd = (rt.match(/hasValidMimeType\s*&&\s*hasValidExtension/g) || []).length;
  const primaryAnd = (rt.match(/hasValidExtension\s*&&\s*hasAcceptableMime/g) || []).length;
  ok(noteAnd >= 1, `the note-attachment fileFilter ANDs MIME and extension (found ${noteAnd})`);
  ok(primaryAnd >= 1, `the primary upload fileFilter ANDs extension and MIME (found ${primaryAnd})`);

  // The note-attachment allowlists themselves still exist (didn't get gutted).
  ok(/const allowedExtensions = \[[\s\S]*?'\.pcap'[\s\S]*?\]/.test(rt), "the note-attachment extension allowlist is still defined");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Upload fileFilter AND-combinator: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Upload fileFilters require both an allowed MIME and an allowed extension — the allowlist holds.");
  process.exit(0);
}

main();
