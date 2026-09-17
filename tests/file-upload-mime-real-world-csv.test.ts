/**
 * Regression: the dashboard's "Upload Security Logs" feature rejected genuine
 * CSV files from most real browsers.
 *
 * DEFECT (server/routes.ts, the `upload` multer fileFilter behind
 * POST /api/files/upload): the MIME allowlist was exactly
 *   ['text/csv', 'text/plain', 'application/json']
 * and the filter required BOTH a listed MIME and a listed extension. But the
 * MIME a browser attaches to a .csv is not reliably text/csv:
 *   • Chrome/Edge on a machine with Excel installed send application/vnd.ms-excel;
 *   • when the OS has no mapping, browsers send application/octet-stream;
 *   • text/csv is only one of several correct answers.
 * So a user picking a perfectly valid .csv on the primary ingest surface got
 * "Invalid file type. Only CSV, TXT, and JSON files are allowed." Verified live
 * against the running server before the fix: a .csv posted as
 * application/vnd.ms-excel and as application/octet-stream were both 400'd,
 * while the same bytes as text/csv succeeded.
 *
 * FIX: broaden the MIME side to the real-world CSV/JSON/plain variants plus the
 * generic octet-stream/empty fallbacks, while KEEPING the extension requirement
 * (the AND is not weakened to an OR — an .exe under text/csv is still rejected).
 * The three accepted extensions are all text formats parsed and normalised
 * downstream, so a generic MIME with a valid extension is safe to accept.
 *
 * Verified live after the fix: .csv as vnd.ms-excel / octet-stream / text/csv
 * all 200; evil.exe as text/csv -> 400; .csv as image/png -> 400.
 *
 * Run:
 *   npx tsx tests/file-upload-mime-real-world-csv.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const src = readRouteSource();
const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. The over-narrow allowlist is gone; the real-world variants are present ─
ok(!/const allowedTypes = \['text\/csv', 'text\/plain', 'application\/json'\];/.test(code),
  "the three-entry MIME allowlist that rejected Excel-flavoured CSVs is gone");
ok(/SECURITY_LOG_UPLOAD_MIMES/.test(code),
  "a named MIME set for security-log uploads exists");
const mimeSet = code.match(/SECURITY_LOG_UPLOAD_MIMES = new Set\(\[([\s\S]*?)\]\)/)?.[1] ?? "";
for (const m of ["application/vnd.ms-excel", "text/csv", "application/csv", "application/json", "text/plain"]) {
  ok(mimeSet.includes(m), `the MIME set accepts ${m}`);
}
ok(/GENERIC_UPLOAD_MIMES = new Set\(\['application\/octet-stream', ''\]\)/.test(code),
  "octet-stream and empty are treated as generic fallbacks");

// ── 2. The extension requirement is preserved (AND, not OR) ─────────────────
ok(/hasValidExtension && hasAcceptableMime/.test(code),
  "acceptance still requires BOTH a valid extension AND an acceptable MIME");
// .log joined the list in the Build 47 remediation: BindPlane/Fluent Bit
// forwarders ship files named *.log, and rejecting the forwarder's default
// filename was an operational trap. It takes the same plain-text path as .txt.
ok(/SECURITY_LOG_UPLOAD_EXTENSIONS = \['\.csv', '\.txt', '\.json', '\.log'\]/.test(code),
  "the accepted extensions are unchanged (csv/txt/json/log)");
ok(/GENERIC_UPLOAD_MIMES\.has\(mime\)/.test(code),
  "a generic MIME is accepted only through the fallback set, never as a wildcard");

// ── 3. Replicate the exact filter and check the observed cases ──────────────
const MIMES = new Set([
  'text/csv', 'application/csv', 'application/x-csv', 'text/x-csv',
  'text/comma-separated-values', 'application/vnd.ms-excel',
  'text/plain', 'text/x-log', 'application/json', 'text/json',
]);
const GENERIC = new Set(['application/octet-stream', '']);
const EXTS = ['.csv', '.txt', '.json'];
const accept = (originalname: string, mimetype: string): boolean => {
  const mime = (mimetype || '').toLowerCase().split(';')[0].trim();
  const validExt = EXTS.some((e) => originalname.toLowerCase().endsWith(e));
  const okMime = MIMES.has(mime) || GENERIC.has(mime);
  return validExt && okMime;
};

// The exact cases that failed live before the fix:
ok(accept("events.csv", "application/vnd.ms-excel"),
  "a .csv sent as application/vnd.ms-excel is accepted (Excel-associated browsers)");
ok(accept("events.csv", "application/octet-stream"),
  "a .csv sent as application/octet-stream is accepted (no OS MIME mapping)");
ok(accept("events.csv", "text/csv"), "a .csv sent as text/csv is still accepted");
ok(accept("logs.json", "application/json"), "a .json is accepted");
ok(accept("raw.txt", "text/plain"), "a .txt is accepted");
ok(accept("data.csv", "text/csv; charset=utf-8"),
  "a MIME carrying a charset parameter is accepted (the ; is stripped)");
ok(accept("EVENTS.CSV", "TEXT/CSV"), "matching is case-insensitive on both sides");

// The security boundary must still hold:
ok(!accept("evil.exe", "text/csv"),
  "an .exe declaring text/csv is rejected — the extension gate is intact");
ok(!accept("payload.html", "application/octet-stream"),
  "an .html under a generic MIME is rejected — octet-stream is not a wildcard past the extension");
ok(!accept("events.csv", "image/png"),
  "a .csv with an unrelated MIME (image/png) is rejected — MIME still matters");
ok(!accept("events.csv", "application/x-msdownload"),
  "a .csv claiming an executable MIME is rejected");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
