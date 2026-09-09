/**
 * ExSIEM Out-of-Box Agent Detection Rules (Wave 13)
 *
 * A curated, MITRE-mapped endpoint detection-rule content pack seeded per-tenant
 * into the `agent_detection_rules` table so the agent's local pre-detection
 * engine (agent/exsiem-predetect.js) catches real endpoint TTPs day-one — even
 * fully offline. Covers all four agent targets:
 *   - process   : lineage, exec, credential theft, persistence, defense evasion,
 *                 LOLBins, ransomware inhibitors
 *   - connection: C2 ports, lateral-movement services, shell-owned egress
 *   - container : privileged / host-namespace / docker-socket / capability escape
 *   - log       : offline-capable thresholded auth-abuse detections
 *
 * Every rule's `definition` MUST pass validateDetectionRule() in server/predetect.ts
 * (a faithful mirror of the agent validator) or it is silently dropped by
 * assembleDetectionRuleBlock — see tests/outofbox-agent-rules.test.ts.
 *
 * All content is original wording; no third-party product branding.
 *
 * #StumpIndustriesLLC;)
 */

import { agentDetectionRules, tenants } from "@shared/schema";
import { probe, takeCapped } from "./sweepCoverage";
import { sql, inArray } from "drizzle-orm";

type Severity = "critical" | "high" | "medium" | "low";
type Target = "process" | "log" | "connection" | "container";

interface RuleCondition {
  field: string;
  regex?: string;
  contains?: string;
  equals?: string;
  prefix?: string;
  suffix?: string;
  nocase?: boolean;
}

interface RuleDefinition {
  id: string;
  name: string;
  severity: Severity;
  target: Target;
  mitre: string;
  match: { any?: RuleCondition[]; all?: RuleCondition[] };
  threshold?: { count: number; windowSecs: number };
}

export interface OutOfBoxAgentRule {
  name: string;
  severity: Severity;
  target: Target;
  mitre: string;
  source: string;
  definition: RuleDefinition;
}

const SOURCE = "exsiem-builtin-pack";

// Small helper so each row and its embedded definition stay consistent without
// repeating name/severity/target/mitre by hand.
function rule(
  id: string,
  name: string,
  severity: Severity,
  target: Target,
  mitre: string,
  match: { any?: RuleCondition[]; all?: RuleCondition[] },
  threshold?: { count: number; windowSecs: number },
): OutOfBoxAgentRule {
  const definition: RuleDefinition = { id, name, severity, target, mitre, match };
  if (threshold) definition.threshold = threshold;
  return { name, severity, target, mitre, source: SOURCE, definition };
}

// ── The pack ──────────────────────────────────────────────────────────────────
export const OUT_OF_BOX_AGENT_RULES: OutOfBoxAgentRule[] = [
  // ───────────────────────── process: lineage & exec ─────────────────────────
  rule(
    "oob-office-spawns-shell",
    "Office application spawning a shell or script host",
    "high", "process", "T1566.001",
    { all: [
      { field: "parentName", regex: "(winword|excel|powerpnt|outlook)\\.exe", nocase: true },
      { field: "cmd", regex: "(powershell|cmd\\.exe|wscript|cscript|mshta)", nocase: true },
    ] },
  ),

  // ───────────────────────── process: credential theft ───────────────────────
  rule(
    "oob-lsass-comsvcs-minidump",
    "LSASS memory dump via comsvcs MiniDump",
    "critical", "process", "T1003.001",
    { any: [{ field: "cmd", regex: "rundll32.*comsvcs.*minidump", nocase: true }] },
  ),
  rule(
    "oob-reg-save-sam-system",
    "Registry SAM/SYSTEM hive export",
    "high", "process", "T1003.002",
    { any: [{ field: "cmd", regex: "reg\\s+save\\s+.*hklm.(sam|system)", nocase: true }] },
  ),
  rule(
    "oob-shadowcopy-create",
    "Volume shadow copy creation for credential access",
    "high", "process", "T1003.003",
    { any: [{ field: "cmd", regex: "(vssadmin[^\\n]{0,128}create[^\\n]{0,128}shadow|wmic[^\\n]{0,128}shadowcopy[^\\n]{0,128}create)", nocase: true }] },
  ),
  rule(
    "oob-etc-shadow-read",
    "Read of /etc/shadow password hashes",
    "high", "process", "T1003.008",
    { any: [{ field: "cmd", regex: "(cat|cp|less|tail|head)\\s+.*/etc/shadow", nocase: true }] },
  ),
  rule(
    "oob-process-memory-dump",
    "Process memory dump via gcore or ptrace",
    "high", "process", "T1003",
    { any: [{ field: "cmd", regex: "(gcore\\s+|gdb\\s+.*(-p|--pid)|strace\\s+.*-p\\s)", nocase: true }] },
  ),

  // ───────────────────────── process: ransomware inhibit ─────────────────────
  rule(
    "oob-shadow-delete-inhibit",
    "Shadow copy deletion / recovery inhibition",
    "critical", "process", "T1490",
    { any: [{ field: "cmd", regex: "(vssadmin\\s+delete\\s+shadows|wbadmin\\s+delete|bcdedit.*recoveryenabled\\s+no)", nocase: true }] },
  ),

  // ───────────────────────── process: persistence ────────────────────────────
  rule(
    "oob-cron-d-write",
    "Persistence via write to /etc/cron.d",
    "medium", "process", "T1053.003",
    { any: [{ field: "cmd", regex: ">\\s*/etc/cron\\.(d|daily|hourly|weekly)", nocase: true }] },
  ),
  rule(
    "oob-systemd-tmp-unit-enable",
    "systemctl enable of a unit under a temp path",
    "high", "process", "T1543.002",
    { any: [{ field: "cmd", regex: "systemctl\\s+enable\\s+.*(/tmp/|/dev/shm/|/var/tmp/)", nocase: true }] },
  ),
  rule(
    "oob-schtasks-create",
    "Scheduled task creation",
    "medium", "process", "T1053.005",
    { any: [{ field: "cmd", regex: "schtasks\\s+/create", nocase: true }] },
  ),
  rule(
    "oob-authorized-keys-append",
    "Append to SSH authorized_keys",
    "high", "process", "T1098.004",
    { any: [{ field: "cmd", regex: ">>\\s*.*authorized_keys", nocase: true }] },
  ),

  // ───────────────────────── process: privilege escalation ───────────────────
  rule(
    "oob-sudoers-nopasswd",
    "Passwordless sudo rule added to sudoers",
    "critical", "process", "T1548.003",
    { any: [{ field: "cmd", regex: "echo[^\\n]{0,128}NOPASSWD[^\\n]{0,128}>>[^\\n]{0,128}sudoers", nocase: true }] },
  ),
  rule(
    "oob-setuid-bit-set",
    "SetUID bit applied to a binary",
    "high", "process", "T1548.001",
    { any: [{ field: "cmd", regex: "chmod\\s+(?:[0-7]*[4-7][0-7]{3}\\b|u\\+s)", nocase: true }] },
  ),

  // ───────────────────────── process: account manipulation ───────────────────
  rule(
    "oob-user-create",
    "Local user account creation",
    "medium", "process", "T1136.001",
    { any: [{ field: "cmd", regex: "\\b(useradd|adduser)\\b", nocase: true }] },
  ),
  rule(
    "oob-privileged-group-add",
    "User added to a privileged group",
    "high", "process", "T1098",
    { any: [{ field: "cmd", regex: "usermod\\s+-a?G\\s+(sudo|wheel|docker|adm|root)", nocase: true }] },
  ),

  // ───────────────────────── process: defense evasion ────────────────────────
  rule(
    "oob-b64-decode-pipe-shell",
    "Base64-decoded payload piped to a shell",
    "high", "process", "T1140",
    { any: [{ field: "cmd", regex: "base64\\s+-d.*\\|\\s*(ba)?sh", nocase: true }] },
  ),
  rule(
    "oob-history-tamper",
    "Shell history tampering",
    "medium", "process", "T1070.003",
    { any: [{ field: "cmd", regex: "(history\\s+-c|rm\\s+.*bash_history|unset\\s+HISTFILE)", nocase: true }] },
  ),
  rule(
    "oob-disable-security-tooling",
    "Disabling host security tooling",
    "high", "process", "T1562.001",
    { any: [{ field: "cmd", regex: "(setenforce\\s+0|systemctl\\s+stop\\s+(auditd|rsyslog|firewalld)|service\\s+(auditd|rsyslog)\\s+stop|ufw\\s+disable)", nocase: true }] },
  ),
  rule(
    "oob-windows-eventlog-clear",
    "Windows event log cleared",
    "high", "process", "T1070.001",
    { any: [{ field: "cmd", regex: "(wevtutil\\s+cl|Clear-EventLog)", nocase: true }] },
  ),

  // ───────────────────────── process: LOLBins / ingress ──────────────────────
  rule(
    "oob-certutil-urlcache",
    "certutil used to download a remote file",
    "high", "process", "T1105",
    { any: [{ field: "cmd", regex: "certutil.*-urlcache.*http", nocase: true }] },
  ),
  rule(
    "oob-bitsadmin-transfer",
    "bitsadmin file transfer",
    "high", "process", "T1197",
    { any: [{ field: "cmd", regex: "bitsadmin.*/transfer", nocase: true }] },
  ),
  rule(
    "oob-regsvr32-scrobj",
    "regsvr32 loading scriptlet via scrobj",
    "high", "process", "T1218.010",
    { any: [{ field: "cmd", regex: "regsvr32.*scrobj", nocase: true }] },
  ),
  rule(
    "oob-mshta-remote",
    "mshta executing a remote resource",
    "high", "process", "T1218.005",
    { any: [{ field: "cmd", regex: "mshta.*http", nocase: true }] },
  ),
  rule(
    "oob-rundll32-javascript",
    "rundll32 executing inline JavaScript",
    "high", "process", "T1218.011",
    { any: [{ field: "cmd", regex: "rundll32.*javascript:", nocase: true }] },
  ),

  // ───────────────────────── process: reverse shells (distinct names) ────────
  rule(
    "oob-python-socket-subprocess",
    "Python socket bound to a subprocess shell",
    "critical", "process", "T1059.004",
    { any: [{ field: "cmd", regex: "python.*(socket|pty).*subprocess", nocase: true }] },
  ),
  rule(
    "oob-ncat-exec-shell",
    "ncat with command execution flag",
    "critical", "process", "T1059.004",
    { any: [{ field: "cmd", regex: "\\bncat\\s+.*-e\\s", nocase: true }] },
  ),

  // ───────────────────────── connection: C2 & lateral movement ───────────────
  rule(
    "oob-c2-port-4444",
    "Outbound connection to common C2 port 4444",
    "high", "connection", "T1571",
    { all: [
      { field: "remotePort", equals: "4444" },
      { field: "direction", equals: "outbound", nocase: true },
    ] },
  ),
  rule(
    "oob-c2-port-1337",
    "Outbound connection to common C2 port 1337",
    "high", "connection", "T1571",
    { all: [
      { field: "remotePort", equals: "1337" },
      { field: "direction", equals: "outbound", nocase: true },
    ] },
  ),
  rule(
    "oob-c2-port-31337",
    "Outbound connection to common C2 port 31337",
    "high", "connection", "T1571",
    { all: [
      { field: "remotePort", equals: "31337" },
      { field: "direction", equals: "outbound", nocase: true },
    ] },
  ),
  rule(
    "oob-outbound-rdp",
    "Outbound RDP session (possible lateral movement)",
    "medium", "connection", "T1021.001",
    { all: [
      { field: "remotePort", equals: "3389" },
      { field: "direction", equals: "outbound", nocase: true },
    ] },
  ),
  rule(
    "oob-outbound-smb",
    "Outbound SMB session (possible lateral movement)",
    "medium", "connection", "T1021.002",
    { all: [
      { field: "remotePort", equals: "445" },
      { field: "direction", equals: "outbound", nocase: true },
    ] },
  ),
  rule(
    "oob-shell-owned-egress",
    "Shell process owning an external network connection",
    "high", "connection", "T1071",
    { all: [
      { field: "process", regex: "(bash|/sh$|/sh\\b|\\bsh\\b|nc|ncat|powershell)", nocase: true },
      { field: "remoteIp", regex: "^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$" },
    ] },
  ),

  // ───────────────────────── container: escape & risky config ────────────────
  rule(
    "oob-container-privileged",
    "Privileged container running",
    "high", "container", "T1610",
    { any: [{ field: "privileged", equals: "true" }] },
  ),
  rule(
    "oob-container-host-pid",
    "Container sharing the host PID namespace",
    "high", "container", "T1611",
    { any: [{ field: "hostPid", equals: "true" }] },
  ),
  rule(
    "oob-container-host-network",
    "Container sharing the host network namespace",
    "medium", "container", "T1611",
    { any: [{ field: "hostNetwork", equals: "true" }] },
  ),
  rule(
    "oob-container-docker-sock-mount",
    "Container with the container-runtime socket mounted",
    "critical", "container", "T1610",
    { any: [{ field: "mountsSock", equals: "true" }] },
  ),
  rule(
    "oob-container-dangerous-caps",
    "Container granted dangerous Linux capabilities",
    "high", "container", "T1611",
    { any: [{ field: "capabilities", regex: "(SYS_ADMIN|SYS_PTRACE|NET_ADMIN|DAC_READ_SEARCH|\\bALL\\b)" }] },
  ),
  rule(
    "oob-container-root-user",
    "Container running as the root user",
    "medium", "container", "T1610",
    { any: [{ field: "rootUser", equals: "true" }] },
  ),

  // ───────────────────────── log: offline thresholded auth abuse ─────────────
  rule(
    "oob-ssh-brute-force",
    "SSH brute-force: repeated failed passwords",
    "high", "log", "T1110.001",
    { any: [{ field: "line", regex: "Failed password" }] },
    { count: 5, windowSecs: 300 },
  ),
  rule(
    "oob-sudo-auth-failures",
    "Repeated sudo authentication failures",
    "medium", "log", "T1548.003",
    { any: [{ field: "line", regex: "sudo:.*authentication failure" }] },
    { count: 3, windowSecs: 300 },
  ),
  rule(
    "oob-su-auth-failures",
    "Repeated su authentication failures",
    "medium", "log", "T1110",
    { any: [{ field: "line", regex: "(su(\\[\\d+\\])?:.*authentication failure|FAILED su)" }] },
    { count: 3, windowSecs: 300 },
  ),
  rule(
    "oob-account-lockout",
    "Account lockout events",
    "medium", "log", "T1110",
    { any: [{ field: "line", regex: "(account locked|pam_tally2?.*deny|user unknown)", nocase: true }] },
    { count: 3, windowSecs: 600 },
  ),
];

// ── Seeder ──────────────────────────────────────────────────────────────────
/**
 * Seed the out-of-box agent detection rules into every tenant, topping each
 * tenant up to the FULL pack. Rules already present (matched by NAME) are left
 * untouched, so partially-seeded tenants are completed and fully-seeded tenants
 * are a no-op. Guarded by a PostgreSQL advisory lock so only one cluster worker
 * seeds at a time.
 */
export async function seedOutOfBoxAgentDetectionRules(): Promise<{ seeded: number; skipped: number }> {
  const { db } = await import("./db");
  const { createChildLogger } = await import("./logger");
  const rulesLog = createChildLogger("agent-rules");
  let seeded = 0;
  let skipped = 0;

  try {
    // Advisory lock key 15204670 — distinct from the correlation-rule seeder
    // (15204669) so the two seeders don't serialize against each other.
    // Session-level advisory locks bind to the CONNECTION that took them, so this
    // MUST run on a pinned client — taking it through the pooled db.execute()
    // meant the paired unlock landed on a different backend, returned false, and
    // the lock stayed held forever, hanging every later seed attempt.
    const _lockClient = await (await import("./db")).pool.connect();
    let _got: any;
    try {
      _got = await _lockClient.query("SELECT pg_try_advisory_lock($1) AS ok", [15204670]);
    } catch (e) {
      // Release before rethrowing so a throw here (statement_timeout / conn reset /
      // slots-reserved) can't leak the pooled client past the log-only outer catch.
      _lockClient.release();
      throw e;
    }
    if (!_got.rows[0]?.ok) {
      // Another worker/node is already seeding. Seeding is idempotent, so SKIP
      // rather than block — the blocking form could wait on a leaked lock forever.
      //
      // Say so. The skip returns the same {seeded: 0} an already-current
      // install returns, so the two were indistinguishable — and if the lock is
      // ever held by a connection that outlives its owner (a hung worker, a
      // pooler that keeps the session), seeding stops for good and the only
      // symptom is a tenant that detects NOTHING. One line makes that greppable
      // instead of silent; it is info, not warn, because on a healthy
      // multi-node install exactly one node wins the lock every cycle.
      rulesLog.info("[Seed] Another node holds the agent detection rules seed lock — skipping this pass");
      _lockClient.release();
      return { seeded: 0, skipped: 0 };
    }

    try {
      const allTenants = takeCapped(
        await db.select({ id: tenants.id, name: tenants.name }).from(tenants).limit(probe(5000)),
        5000, "out-of-box-agent-rules:tenants", "tenant",
      );

      if (allTenants.length === 0) {
        rulesLog.info("[Seed] No tenants found — agent detection rules will be seeded when first tenant is created");
        return { seeded: 0, skipped: 0 };
      }

      const tenantIds: string[] = (allTenants as Array<{ id: string; name?: string }>).map(t => t.id);
      const existing = await db
        .select({ tenantId: agentDetectionRules.tenantId, name: agentDetectionRules.name })
        .from(agentDetectionRules)
        .where(inArray(agentDetectionRules.tenantId, tenantIds));
      const existingByTenant = new Map<string, Set<string>>();
      for (const r of existing as Array<{ tenantId: string | null; name: string }>) {
        if (!r.tenantId) continue;
        let s = existingByTenant.get(r.tenantId);
        if (!s) { s = new Set<string>(); existingByTenant.set(r.tenantId, s); }
        s.add(r.name);
      }

      const ruleValues = (allTenants as Array<{ id: string }>).flatMap(tenant => {
        const have = existingByTenant.get(tenant.id) ?? new Set<string>();
        const seen = new Set<string>(); // de-dupe any repeated names inside the pack
        const out: any[] = [];
        for (const r of OUT_OF_BOX_AGENT_RULES) {
          if (have.has(r.name) || seen.has(r.name)) continue;
          seen.add(r.name);
          out.push({
            tenantId: tenant.id,
            name: r.name,
            severity: r.severity,
            target: r.target,
            definition: r.definition,
            mitre: r.mitre,
            enabled: true,
            source: r.source,
          });
        }
        return out;
      });
      skipped = tenantIds.length * OUT_OF_BOX_AGENT_RULES.length - ruleValues.length;

      if (ruleValues.length > 0) {
        const CHUNK = 1000;
        for (let i = 0; i < ruleValues.length; i += CHUNK) {
          await db.insert(agentDetectionRules).values(ruleValues.slice(i, i + CHUNK)).onConflictDoNothing();
        }
        seeded = ruleValues.length;
        const toppedTenants = new Set(ruleValues.map((r: any) => r.tenantId)).size;
        rulesLog.info(`[Seed] Seeded/topped-up ${ruleValues.length} agent detection rules across ${toppedTenants} tenant(s)`);
      }
    } finally {
      try {
        await _lockClient.query("SELECT pg_advisory_unlock($1)", [15204670]);
      } finally {
        _lockClient.release();
      }
    }
  } catch (err: any) {
    rulesLog.error(`[Seed] Failed to seed agent detection rules: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }

  return { seeded, skipped };
}
