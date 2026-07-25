/**
 * Upload fileFilters must require BOTH an allowed MIME AND an allowed extension
 * (server/routes.ts note-attachment + primary upload multer configs).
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
import { readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

// Line-comment-only strip so the fix's own explanatory comment can't satisfy/─break a match.
const strip = (s: string) => s.replace(/(^|[^:])\/\/[^\n]*/g, "$1").replace(/\/\*[\s\S]*?\*\//g, "");

function main() {
  const rt = strip(readFileSync(join(process.cwd(), "server/routes.ts"), "utf8"));

  // No fileFilter may OR the two allowlist checks (that defeats the allowlist).
  ok(!/hasValidMimeType\s*\|\|\s*hasValidExtension/.test(rt),
    "no upload fileFilter combines MIME/extension allowlists with || (OR defeats the allowlist)");

  // Both fileFilters (primary upload + note-attachment) must AND them.
  const andCount = (rt.match(/hasValidMimeType\s*&&\s*hasValidExtension/g) || []).length;
  ok(andCount >= 2, `both fileFilters require MIME && extension (found ${andCount} AND-combined checks)`);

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
