/**
 * Wazuh file-integrity alerts must name the file that changed.
 *
 * WHAT WAS WRONG. Wazuh's `rule.description` for a FIM alert is generic —
 * "Integrity checksum changed." — and the path lives in `syscheck.path`.
 * parseWazuh read syscheck for `user` and `action` and then dropped the path, so
 * the normalized message was:
 *
 *     [550] Integrity checksum changed.
 *
 * An analyst saw a checksum change with no subject, and four shipped detections
 * could not fire at all, because every one of them keys on the path. File
 * integrity monitoring of the most security-critical files on a Linux host was
 * present in the rule list and structurally incapable of detecting anything —
 * coverage on paper only, which is worse than no rule, because a missing rule
 * gets noticed.
 *
 * WHAT THIS ASSERTS. Not the wording of the message — the property that made the
 * defect matter: the shipped rule regexes that key on /etc/passwd and friends
 * actually match the PARSED record, which is the only form the detection engine
 * ever sees. A future edit that keeps a message mentioning the path but stops
 * satisfying the rules still fails here; an edit that merely reformats does not.
 *
 * The near-miss case is deliberate. Making a dropped field visible is exactly
 * how a latent over-broad rule becomes a live false positive, so a benign FIM
 * event on an ordinary path must remain unmatched by the /etc/passwd rules.
 */

import { parseLogLine } from "../server/logParsers";

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

/** The shipped rule bodies these four detections use, verbatim. */
const RULES: Array<{ name: string; re: RegExp }> = [
  { name: "/etc/passwd or /etc/shadow Modified",           re: /(\/etc\/passwd|\/etc\/shadow|\/etc\/sudoers)/i },
  { name: "Linux /etc/passwd Modification",                re: /(\/etc\/passwd|\/etc\/shadow|\/etc\/sudoers|useradd|usermod)/i },
  { name: "Linux /etc/passwd or /etc/shadow Modification", re: /(\/etc\/passwd|\/etc\/shadow|\/etc\/sudoers)/i },
  { name: "Path Traversal Attack",                         re: /(\.\.\/\.\.\/|%2e%2e%2f|\/etc\/(passwd|shadow))/i },
];

function fimLine(path: string, event = "modified"): string {
  return JSON.stringify({
    timestamp: "2026-06-30T12:05:44.900+0000",
    rule: { level: 7, description: "Integrity checksum changed.", id: "550", groups: ["ossec", "syscheck"] },
    agent: { id: "008", name: "db-primary", ip: "10.0.5.10" },
    syscheck: { path, event, sha256_after: "9b74c9897bac770ffc029102a200c5de2a3d4e5f60718293a4b5c6d7e8f90112", uname_after: "root" },
  });
}

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  Wazuh FIM: the changed file reaches the detection engine");
  console.log("═══════════════════════════════════════════════════════════");

  const parsed: any = parseLogLine(fimLine("/etc/passwd"));
  ok(!!parsed, "the wazuh FIM record parses at all");
  if (!parsed) { report(); return; }

  ok(String(parsed.parserUsed) === "wazuh", `it is claimed by the wazuh parser (got '${parsed.parserUsed}')`);

  const msg = String(parsed.message ?? "");
  console.log(`\n  parsed message: ${msg}\n`);

  // The defect, stated as the engine sees it.
  for (const r of RULES) {
    ok(r.re.test(msg), `rule "${r.name}" matches the PARSED message — it could not before, so this detection was inert`);
  }

  // The generic prefix other rules, fixtures and saved searches already match on
  // must survive: the path was APPENDED, not substituted.
  ok(/^\[550\] Integrity checksum changed\./.test(msg),
    "the original '[id] description' prefix is preserved, so nothing that matched before stops matching");

  // The change verb and owner are diagnostic on their own — an analyst reading
  // the alert should not need the raw payload to know what happened.
  ok(/event=modified/.test(msg), "the change verb (added/modified/deleted) is stated");
  ok(/owner=root/.test(msg), "the owning user is stated");

  // ── Near miss: visibility must not manufacture false positives ─────────────
  const benign: any = parseLogLine(fimLine("/var/lib/app/cache.dat"));
  const benignMsg = String(benign?.message ?? "");
  ok(/file=\/var\/lib\/app\/cache\.dat/.test(benignMsg), "a benign FIM event also names its file");
  const wrongly = RULES.filter((r) => r.re.test(benignMsg)).map((r) => r.name);
  ok(wrongly.length === 0,
    `an ordinary file change does NOT match the /etc/passwd rules — otherwise this fix trades a blind spot for an alert storm${wrongly.length ? ` (matched: ${wrongly.join(", ")})` : ""}`);

  // A record with no syscheck block at all must be untouched.
  const nonFim: any = parseLogLine(JSON.stringify({
    timestamp: "2026-06-30T12:05:44.900+0000",
    rule: { level: 3, description: "sshd: authentication success.", id: "5715" },
    agent: { id: "008", name: "db-primary", ip: "10.0.5.10" },
  }));
  ok(String(nonFim?.message ?? "") === "[5715] sshd: authentication success.",
    "a non-FIM wazuh alert is unchanged — no empty 'file=' noise appended");

  report();
}

function report(): void {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Wazuh FIM path detection: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    console.log("\nA FIM alert that does not name the file cannot drive a file-based");
    console.log("detection, however many such rules are shipped.");
    process.exit(1);
  }
  console.log("\n✅ the changed path reaches the rules that need it.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
