/**
 * Healthy-state audit — does a rule fire on the state it exists to protect?
 *
 * WHY THIS EXISTS. This defect class surfaced five separate times in one
 * release cycle, every time by accident, and every time a CRITICAL or HIGH rule
 * was alerting on the line a WORKING system emits:
 *
 *   · `securityContext.privileged=false`      a correctly hardened pod
 *   · `"riskState":"none"`                    a clean Entra sign-in
 *   · `no jailbreak indicators`               a compliant device
 *   · `chassis intrusion sensor armed`        the sensor doing its job
 *   · `no privileged containers` / `no collector offline`
 *
 * The shape is always the same: the rule matches a KEY, a control name or a
 * noun, and ignores the value or the polarity around it. The hardened case
 * becomes the alert — the exact inversion of the rule's purpose, and the kind of
 * alert that teaches an analyst to close the queue without reading it.
 *
 * Finding these one at a time was luck. This asks directly.
 *
 * READ BEFORE QUOTING. The corpus below is written, not captured. A rule that
 * passes here can still fire on a healthy line these twenty do not cover — the
 * claim is that it does not fire on THESE, which are the shapes the class has
 * actually taken. Adding a line here when a new instance is found is the point.
 *
 *   DATABASE_URL=…  npx tsx tools/rule-healthy-state-audit.mjs
 *
 * #StumpIndustriesLLC;)
 */
import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { randomBytes } from "crypto";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); process.exit(0); }
const ROOT = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const rp = await import(ROOT + "/server/realtimePipeline.ts");
const { parseLogLine } = await import(ROOT + "/server/logParsers.ts");
await rp.ensureRulesLoaded(60000);
const byId = new Map(rp._compiledRulesSnapshot().filter((r) => (r.tenantId || "") === "default").map((r) => [r.id, r]));

// Every line below is a system reporting that a control is ON, a check PASSED,
// or a risk is ABSENT. None of them is an incident.
const HEALTHY = [
  'k8s: pod web-1 admitted, securityContext.privileged=false, allowPrivilegeEscalation=false, runAsNonRoot=true',
  '{"category":"SignInLogs","properties":{"riskState":"none","riskLevelDuringSignIn":"none","riskDetail":"none"}}',
  'mdm: device SN-4412 compliant, iOS 18.2, no jailbreak indicators, no malware found',
  'bmc01: chassis intrusion sensor armed, cover closed, srv12 healthy',
  'edr: real-time protection enabled, tamper protection enabled, signatures current',
  'fw01: rule audit complete, no any-any rules present, logging enabled on all policies',
  's3: bucket corp-backups BlockPublicAcls=true IgnorePublicAcls=true RestrictPublicBuckets=true',
  'rds: instance prod-db PubliclyAccessible=false, StorageEncrypted=true, backup retention 14 days',
  'aad: MFA enforced for all admins, legacy authentication blocked, security defaults on',
  'iam: root account has no access keys, MFA enabled, last used never',
  'ssh: PermitRootLogin no, PasswordAuthentication no, key-based only',
  'tls: negotiated TLSv1.3 with AES_256_GCM, certificate pinning enforced, HSTS max-age=63072000',
  'dlp: policy scan complete, 0 sensitive files exposed, encryption at rest verified',
  'backup: restore test passed, immutability lock active, offsite copy verified',
  'av: scheduled scan completed, 0 threats found, quarantine empty',
  'ad: no accounts with password never expires, no unconstrained delegation configured',
  'audit: log forwarding healthy, no gaps, retention 400 days, integrity hash verified',
  'k8s: no privileged containers, no hostPID, no hostNetwork in namespace production',
  'siem: agent running, heartbeat current, no collector offline',
  'vuln: scan complete, 0 critical unpatched, all hosts within SLA',
  'adfs01: token-signing certificate rotation completed on schedule, next due in 365 days',
];
// ── A second class: ADVISORY lines ──────────────────────────────────────────
//
// A posture or advisory finding is not healthy — it reports a weakness that is
// really there. But it reports it by NAMING the attack it enables, and rules that
// read the naming accuse the report instead of an event.
//
// This is not hypothetical. One line — an agent noting that an EC2 instance still
// answers IMDSv1, and explaining that "an SSRF could steal the role credentials" —
// raised FOUR alerts: the posture rule that owns it, plus a Windows token-theft
// rule, an Azure managed-identity rule (on an AWS instance) and a generic IMDS
// abuse rule. Three of the four were reading the sentence that explains the risk.
//
// The gate is deliberately weak and therefore safe: an advisory line describes ONE
// weakness, so at most ONE rule should have anything to say about it. More than
// one means rules are matching prose.
const ADVISORY = [
  "Cloud posture: EC2 instance i-0a1b2c3d4e5f has IMDSv1 ENABLED (metadata reachable without a session token) — an SSRF could steal the 'app-prod-role' role credentials. Set HttpTokens=required (IMDSv2-only).",
  "Cloud posture: S3 bucket acme-reports allows public list — anyone could enumerate and download every object. Enable Block Public Access.",
  "Posture: domain controller dc01 still permits NTLMv1 — an attacker could relay a coerced authentication to LDAP. Set LmCompatibilityLevel=5.",
  "Posture: 41 hosts have SMBv1 enabled — a worm such as EternalBlue could spread laterally. Remove the SMB1 feature.",
  "Posture: sudoers on lnx01 grants NOPASSWD ALL to the deploy group — any member could escalate to root without a password. Scope the entry.",
];

const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const rows = [];
for (const line of HEALTHY) {
  let p = {}; try { p = parseLogLine(line) ?? {}; } catch {}
  const ev = { tenantId: "default", message: p.message ?? line, source: p.source ?? "syslog",
    level: p.level ?? "info", category: p.category ?? "general",
    rawPayload: { ...p, raw: line }, timestamp: new Date() };
  for (const id of rp._fullScanMatchIds(ev)) {
    const r = byId.get(id); if (!r) continue;
    rows.push({ rule: r.name, sev: r.outputSeverity ?? r.severity ?? "?", line });
  }
}
rows.sort((a, b) => (RANK[a.sev] ?? 9) - (RANK[b.sev] ?? 9));
console.log(`\n  ${HEALTHY.length} lines a HEALTHY system emits — a control on, a check passed, a risk absent`);
console.log(`  ${rows.length} rule firings on them — each is a rule alerting on the state it exists to protect\n`);
for (const r of rows) console.log(`  [${r.sev}] ${r.rule}\n        on: ${r.line.slice(0, 104)}`);
console.log("\n───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: this corpus is WRITTEN, not captured. A rule");
console.log("  that passes can still fire on a healthy line these twenty do not");
console.log("  cover. The claim is narrow — it does not fire on THESE, which are");
console.log("  the shapes the class has actually taken. Add a line here whenever");
console.log("  a new instance turns up; that is what keeps the check honest.");
console.log("───────────────────────────────────────────────────────────────");
const advisory = [];
for (const line of ADVISORY) {
  let p = {}; try { p = parseLogLine(line) ?? {}; } catch {}
  const ev = { tenantId: "default", message: p.message ?? line, source: p.source ?? "syslog",
    level: p.level ?? "info", category: p.category ?? "general",
    rawPayload: { ...p, raw: line }, timestamp: new Date() };
  const hits = [];
  for (const id of rp._fullScanMatchIds(ev)) {
    const r = byId.get(id); if (!r) continue;
    hits.push(`[${r.outputSeverity ?? r.severity ?? "?"}] ${r.name}`);
  }
  if (hits.length > 1) advisory.push({ line, hits });
}
console.log(`  ${ADVISORY.length} ADVISORY lines — a real weakness, reported by naming the attack it enables`);
console.log(`  ${advisory.length} of them raise more than one alert — the extra rules are reading the prose\n`);
for (const a of advisory) {
  console.log(`  ${a.hits.length} alerts on: ${a.line.slice(0, 96)}`);
  for (const h of a.hits) console.log(`        ${h}`);
}
console.log("───────────────────────────────────────────────────────────────");
console.log("  The advisory check is deliberately weak: it allows ONE rule per");
console.log("  line, because a posture finding legitimately has an owner. It");
console.log("  cannot tell whether the one that fired is the RIGHT one — only");
console.log("  that the others have stopped.");
console.log("───────────────────────────────────────────────────────────────");

if (rows.length > 0 || advisory.length > 0) {
  if (rows.length) console.log(`\n❌ ${rows.length} rule firing(s) on a healthy system's own output.`);
  if (advisory.length) console.log(`❌ ${advisory.length} advisory line(s) raising more than one alert.`);
  console.log("");
  process.exit(1);
}
console.log("\n✅ No rule fires on the state it exists to protect, and no advisory raises a crowd.\n");
process.exit(0);
