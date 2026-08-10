/**
 * /api/logs/normalize-auto must not disagree with /api/logs/ingest about a line.
 *
 * detectAndNormalize ran ~16 rule-based shape detectors, then an LLM, then
 * bestEffortParse. It never consulted server/logParsers — the product's own
 * thousands of named vendor parsers — for the FORMAT; buildNormalizedLog used the
 * chain only to backfill source/category. So a Palo Alto TRAFFIC line and an sshd
 * auth line, both claimed cleanly by a purpose-written parser, came back as
 * detectedFormat "unknown" and were normalised by best effort. An external live
 * sweep flagged exactly those two of its 16 formats as `format=unknown`.
 *
 * That mattered twice over: this endpoint is aliased as /api/siem/logs/ingest, so
 * the two ingest paths described the same line differently; and an operator
 * onboarding a Palo Alto source was told the product did not recognise it.
 *
 * The chain is now a detection step. This suite asserts the reported formats are
 * recognised, that a genuinely unrecognised line still falls through (the step
 * must not swallow the LLM/best-effort path), and that the pre-existing
 * rule-based detectors still win — the fix must add coverage, never steal it.
 *
 * Run: npx tsx tests/normalizer-parser-chain-fallback.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://placeholder@127.0.0.1:1/placeholder";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-" + "x".repeat(24);

const { detectAndNormalize } = await import("../server/autoLogNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const PALO = "1,2026/08/09 14:22:11,001801010101,TRAFFIC,end,2049,2026/08/09 14:22:11,192.168.1.101,8.8.8.8,0.0.0.0,0.0.0.0,allow-dns,,,dns,vsys1,trust,untrust,eth1,eth2,LF,2026/08/09 14:22:11,12345,1,53412,53,0,0,0x400000,udp,allow,340,120,220,4";
const SSH  = "Aug  9 14:01:02 webserver sshd[1234]: Failed password for invalid user admin from 203.0.113.1 port 22 ssh2";
const CEF  = "CEF:0|Microsoft|Defender|1.0|1000|Malware detected|8|src=192.168.1.101 suser=jdoe";
const JSONL = '{"timestamp":"2026-08-09T14:22:11Z","level":"error","message":"boom","src_ip":"10.0.0.9"}';
const GARBAGE = "zzz qqq 12345 not a log at all";

async function main() {
  console.log("=== the two formats an external sweep reported as unknown ===");
  const palo = await detectAndNormalize(PALO, "t");
  ok(palo.detectedFormat !== "unknown", `palo alto is recognised (detectedFormat=${palo.detectedFormat})`);
  ok(palo.category === "firewall", `…and carries the parser's category (${palo.category})`);
  ok(palo.sourceIp === "192.168.1.101", `…and the parser's source IP (${palo.sourceIp})`);

  const ssh = await detectAndNormalize(SSH, "t");
  ok(ssh.detectedFormat !== "unknown", `sshd auth is recognised (detectedFormat=${ssh.detectedFormat})`);
  ok(ssh.category === "authentication", `…and carries the parser's category (${ssh.category})`);
  ok(ssh.level === "warning" || ssh.level === "warn",
    `…and the parser's level rather than a best-effort default (${ssh.level})`);

  console.log("\n=== the pre-existing detectors still win (added coverage, not stolen) ===");
  const cef = await detectAndNormalize(CEF, "t");
  ok(cef.detectedFormat === "cef", `CEF still detected by its own rule (${cef.detectedFormat})`);
  const js = await detectAndNormalize(JSONL, "t");
  ok(js.detectedFormat === "json", `JSON still detected by its own rule (${js.detectedFormat})`);

  console.log("\n=== an unrecognised line still falls through ===");
  // The chain marks a line nothing claimed as parserUsed "raw"; the step must
  // return null for it so the LLM / best-effort path is reached exactly as before.
  const g = await detectAndNormalize(GARBAGE, "t");
  ok(g.detectedFormat !== "raw",
    `garbage does not get labelled with the chain's "raw" marker (got ${g.detectedFormat})`);
  ok(typeof g.message === "string" && g.message.length > 0,
    "…and still produces a normalised record rather than throwing");

  console.log(`\n=== normalizer-parser-chain-fallback: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
}
// Force exit on success. detectAndNormalize pulls in server/db (a pg Pool with
// idle keep-alive connections) and the aiModelProvider singleton, both of which
// keep the event loop alive, so without this the process hangs indefinitely
// AFTER every assertion has passed — a 7-minute wait for the harness timeout on
// a green run, and a wedged CI step if this is ever wired into a workflow. The
// other 300+ standalone tests already end this way.
main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
