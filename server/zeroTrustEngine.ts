// INTEGRATION REQUIRED - Add to server/index.ts:
// import { startZeroTrustScheduler } from "./zeroTrustEngine";
// import { registerZeroTrustRoutes } from "./zeroTrustRoutes";
// (in startServer, after registerCommunityRoutes):
//   startZeroTrustScheduler();
//   registerZeroTrustRoutes(app);

/**
 * ExSIEM Zero Trust Posture Engine v1.0.0
 *
 * Evaluates the organization's Zero Trust security posture from evidence
 * in the ingested log data, following the NIST SP 800-207 Zero Trust Architecture.
 *
 * Six Pillars:
 *   Identity     (25 pts) — MFA, privileged account monitoring, SSO
 *   Device       (20 pts) — EDR/endpoint telemetry, device compliance
 *   Network      (20 pts) — Micro-segmentation, east-west monitoring, firewall coverage
 *   Application  (15 pts) — WAF, API security, least-privilege access
 *   Data         (10 pts) — DLP, CASB, data classification, encryption in transit
 *   Visibility   (10 pts) — SIEM coverage, UEBA, log completeness
 *
 * Total: 100 points
 * Maturity levels: initial (0-40), advanced (41-70), optimal (71-100)
 */

import {
  pgTable, text, varchar, timestamp, jsonb, real, index,
} from "drizzle-orm/pg-core";
import { sql, eq, and, desc, gte, count } from "drizzle-orm";
import { db } from "./db";
import { tenants, securityLogs, alerts } from "@shared/schema";
import { createChildLogger } from "./logger";
import { escapeLike } from "./storage";
import { probe, takeCapped } from "./sweepCoverage";

const log = createChildLogger("zero-trust");

// ── Schema (inline, auto-created) ─────────────────────────────────────────────

export const zeroTrustAssessments = pgTable("zero_trust_assessments", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  assessedAt: timestamp("assessed_at").defaultNow(),
  overallScore: real("overall_score").notNull().default(0),
  maturityLevel: text("maturity_level", {
    enum: ["initial", "advanced", "optimal"],
  }).notNull().default("initial"),
  pillarScores: jsonb("pillar_scores").notNull().default({}),
  gaps: jsonb("gaps").notNull().default([]),
  improvements: jsonb("improvements").notNull().default([]),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_zero_trust_assessments_tenant").on(table.tenantId),
  index("idx_zero_trust_assessments_assessed_at").on(table.assessedAt),
]);

export type ZeroTrustAssessment = typeof zeroTrustAssessments.$inferSelect;

// ── DB Initialization ─────────────────────────────────────────────────────────

export async function ensureTableExists(): Promise<void> {
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS zero_trust_assessments (
        id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
        assessed_at timestamp DEFAULT now(),
        overall_score real NOT NULL DEFAULT 0,
        maturity_level text NOT NULL DEFAULT 'initial',
        pillar_scores jsonb NOT NULL DEFAULT '{}',
        gaps jsonb NOT NULL DEFAULT '[]',
        improvements jsonb NOT NULL DEFAULT '[]',
        created_at timestamp DEFAULT now()
      )
    `);
    // A `pgTable` declared HERE rather than in shared/schema.ts is invisible to
    // `drizzle-kit push`, which only reads shared/schema.ts. Its `index(...)`
    // clauses are therefore decorative: nothing ever applies them, and the
    // declaration reads as a promise the database never made. Measured across
    // server/*.ts, 21 of 50 such indexes did not exist in a live database.
    // Created explicitly here, in the same DDL that creates the table.
    for (const ddl of [
      `CREATE INDEX IF NOT EXISTS idx_zero_trust_assessments_tenant ON zero_trust_assessments(tenant_id)`,
      `CREATE INDEX IF NOT EXISTS idx_zero_trust_assessments_assessed_at ON zero_trust_assessments(assessed_at)`,
    ]) {
      await db.execute(sql.raw(ddl)).catch(() => {});
    }
  } catch (err) {
    const _e = err as any;
    log.error(`Failed to ensure zero_trust_assessments table: ${_e?.message ?? String(err)}${_e?.cause?.message ? ` | cause: ${_e.cause.message}` : ''}`, { stack: _e?.stack });
  }
}

// ── Types ─────────────────────────────────────────────────────────────────────

export interface PillarScores {
  identity: number;
  device: number;
  network: number;
  application: number;
  data: number;
  visibility: number;
}

export interface Gap {
  pillar: keyof PillarScores;
  issue: string;
  recommendation: string;
  impact: "high" | "medium" | "low";
}

export interface Improvement {
  pillar: keyof PillarScores;
  action: string;
  estimatedScoreGain: number;
  effort: "low" | "medium" | "high";
  description: string;
}

export interface AssessmentResult {
  id: string;
  tenantId: string;
  assessedAt: Date;
  overallScore: number;
  maturityLevel: "initial" | "advanced" | "optimal";
  pillarScores: PillarScores;
  gaps: Gap[];
  improvements: Improvement[];
  createdAt: Date;
}

// ── Score Maximums ─────────────────────────────────────────────────────────────

const PILLAR_MAX: PillarScores = {
  identity: 25,
  device: 20,
  network: 20,
  application: 15,
  data: 10,
  visibility: 10,
};

// ── Log Analysis Helpers ───────────────────────────────────────────────────────

/** Count logs matching a keyword in the message or source, last N days.
 *  Uses ILIKE (compatible with GIN trigram indexes) and caps the counted match
 *  set at 501 rows — the highest scoring threshold is the firewall pillar's
 *  `>= 500` tier, so the cap must clear it or that tier (and EDR's `>= 200`
 *  tier) become unreachable and well-instrumented tenants are under-scored.
 *  Returns 0 on query error. */
async function countMatchingLogs(
  tenantId: string,
  patterns: string[],
  days = 7
): Promise<number> {
  const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();

  // ILIKE is equivalent to LOWER(x) LIKE LOWER(pattern) and works with gin_trgm_ops
  const conditions = patterns.map(
    p => sql`(message ILIKE ${`%${escapeLike(p)}%`} OR source ILIKE ${`%${escapeLike(p)}%`})`
  );

  try {
    // Bound the work to the most-recent 50k rows in the window (an index-driven
    // scan on (tenant_id, timestamp)) BEFORE applying the un-indexable ILIKE
    // filter. Without this bound, a tenant with millions of logs and few/no
    // pattern matches forces a full seq-scan of the whole window — the query
    // would blow past statement_timeout, never persist, and get re-triggered on
    // every page load, saturating the connection pool. This is a heuristic
    // maturity score, so "are there matches among recent activity" is sufficient.
    const result = await db.execute(sql`
      SELECT COUNT(*) AS cnt FROM (
        SELECT 1 FROM (
          SELECT message, source FROM security_logs
          WHERE tenant_id = ${tenantId}
            AND timestamp >= ${since}
          ORDER BY timestamp DESC
          LIMIT 50000
        ) _recent
        WHERE (${sql.join(conditions, sql` OR `)})
        LIMIT 501
      ) _zt_match
    `);
    return parseInt((result.rows?.[0] as any)?.cnt ?? "0", 10);
  } catch (err: any) {
    log.debug(`Zero trust log-count query failed: ${err?.message ?? String(err)}`);
    return 0;
  }
}

/** Count distinct log sources seen in the last N days */
async function countActiveSources(tenantId: string, days = 7): Promise<number> {
  const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
  try {
    // Bound to the most-recent 50k rows (index-driven on (tenant_id, timestamp))
    // before the COUNT(DISTINCT), and guard with try/catch — mirroring the hardened
    // countMatchingLogs. Without the bound a huge window forces a full scan that can
    // blow past statement_timeout and fail the whole assessment on every page load.
    const result = await db.execute(sql`
      SELECT COUNT(DISTINCT source) AS cnt FROM (
        SELECT source FROM security_logs
        WHERE tenant_id = ${tenantId} AND timestamp >= ${since}
        ORDER BY timestamp DESC
        LIMIT 50000
      ) _recent
    `);
    return parseInt((result.rows?.[0] as any)?.cnt ?? "0", 10);
  } catch (err: any) {
    log.debug(`Zero trust active-sources query failed: ${err?.message ?? String(err)}`);
    return 0;
  }
}

/**
 * Count active alert rules — the ones an engine actually runs.
 *
 * This counted `detection_rules`, which nothing evaluates against logs: the
 * realtime pipeline compiles `correlation_rules`. Every tenant is seeded with
 * six enabled detection_rules rows, so a brand-new tenant with no correlation
 * coverage at all scored six rules of Zero Trust detection posture — a posture
 * score built from rules that have never examined an event.
 *
 * `correlation_rules` is what the pipeline loads (see refreshRules in
 * server/realtimePipeline.ts), so it is what "active alert rules" means here.
 */
async function countAlertRules(tenantId: string): Promise<number> {
  const [gateResult, ruleResult] = await Promise.all([
    db.execute(sql`
      SELECT COUNT(*) AS cnt FROM gate_rules WHERE tenant_id = ${tenantId} AND is_enabled = true
    `),
    db.execute(sql`
      SELECT COUNT(*) AS cnt FROM correlation_rules WHERE tenant_id = ${tenantId} AND is_enabled = true
    `).catch(() => ({ rows: [{ cnt: "0" }] })),
  ]);
  return (
    parseInt((gateResult.rows?.[0] as any)?.cnt ?? "0", 10) +
    parseInt((ruleResult.rows?.[0] as any)?.cnt ?? "0", 10)
  );
}

/** Count total logs in the last 7 days for completeness score */
const ZT_RECENT_LOG_CAP = 50_000;
async function countRecentLogs(tenantId: string, days = 7): Promise<number> {
  // Bounded like countMatchingLogs/countActiveSources: this was the one exact
  // 7-day COUNT(*) left, and on a high-volume tenant it blew past
  // statement_timeout and failed the whole assessment on every page load.
  try {
  const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
  const result = await db.execute(sql`
    SELECT COUNT(*) AS cnt FROM (
      SELECT 1 FROM security_logs WHERE tenant_id = ${tenantId} AND timestamp >= ${since}
      LIMIT ${ZT_RECENT_LOG_CAP}
    ) _zt_recent
  `);
  return parseInt((result.rows?.[0] as any)?.cnt ?? "0", 10);
  } catch {
    return 0;
  }
}

// ── Pillar Scorers ─────────────────────────────────────────────────────────────

/**
 * IDENTITY PILLAR (max 25 pts)
 * Evidence: MFA events, privileged account monitoring logs, SSO/auth logs
 */
async function scoreIdentity(tenantId: string): Promise<{ score: number; gaps: Gap[]; improvements: Improvement[] }> {
  const gaps: Gap[] = [];
  const improvements: Improvement[] = [];

  // MFA evidence (up to 10 pts)
  const mfaCount = await countMatchingLogs(tenantId, [
    "mfa", "two-factor", "2fa", "totp", "authenticator",
    "multi-factor", "otp", "yubikey", "webauthn", "fido",
  ]);
  const mfaScore = mfaCount >= 100 ? 10 : mfaCount >= 20 ? 7 : mfaCount >= 5 ? 4 : mfaCount > 0 ? 2 : 0;

  if (mfaScore < 10) {
    gaps.push({
      pillar: "identity",
      issue: mfaCount === 0
        ? "No MFA authentication events detected in logs"
        : `Low MFA adoption — only ${mfaCount} events detected`,
      recommendation: "Enforce MFA for all users, especially privileged accounts. Enable MFA logging in your IdP.",
      impact: mfaCount === 0 ? "high" : "medium",
    });
    improvements.push({
      pillar: "identity",
      action: "Enforce MFA organization-wide",
      estimatedScoreGain: 10 - mfaScore,
      effort: "medium",
      description: "Require MFA for all interactive logins. Configure your IdP (Okta, Azure AD, etc.) to log MFA events to ExSIEM.",
    });
  }

  // Privileged account monitoring (up to 8 pts)
  const privCount = await countMatchingLogs(tenantId, [
    "sudo", "privilege", "admin", "root", "escalat",
    "privileged", "runas", "psexec", "su ", "wheel",
  ]);
  const privScore = privCount >= 50 ? 8 : privCount >= 10 ? 5 : privCount > 0 ? 3 : 0;

  if (privScore < 8) {
    gaps.push({
      pillar: "identity",
      issue: privCount === 0
        ? "No privileged account activity logging detected"
        : "Incomplete privileged account monitoring coverage",
      recommendation: "Enable sudo/privilege logging on all Linux hosts. Enable Windows event ID 4672 (Special Logon) forwarding.",
      impact: privCount === 0 ? "high" : "medium",
    });
  }

  // SSO presence (up to 7 pts)
  const ssoCount = await countMatchingLogs(tenantId, [
    "saml", "sso", "oauth", "openid", "oidc", "okta",
    "azure ad", "active directory", "ldap", "kerberos", "jwt",
  ]);
  const ssoScore = ssoCount >= 50 ? 7 : ssoCount >= 10 ? 4 : ssoCount > 0 ? 2 : 0;

  if (ssoScore < 7) {
    gaps.push({
      pillar: "identity",
      issue: "Limited SSO/centralized authentication evidence",
      recommendation: "Integrate your SSO provider (Okta, Azure AD, SAML) with ExSIEM for centralized identity visibility.",
      impact: "medium",
    });
    improvements.push({
      pillar: "identity",
      action: "Integrate SSO/IdP logging",
      estimatedScoreGain: 7 - ssoScore,
      effort: "low",
      description: "Configure your identity provider to forward authentication events. This improves both visibility and the Identity pillar score.",
    });
  }

  return {
    score: Math.min(PILLAR_MAX.identity, mfaScore + privScore + ssoScore),
    gaps,
    improvements,
  };
}

/**
 * DEVICE PILLAR (max 20 pts)
 * Evidence: EDR/endpoint telemetry, device compliance logs
 */
async function scoreDevice(tenantId: string): Promise<{ score: number; gaps: Gap[]; improvements: Improvement[] }> {
  const gaps: Gap[] = [];
  const improvements: Improvement[] = [];

  // EDR coverage (up to 12 pts)
  const edrCount = await countMatchingLogs(tenantId, [
    "crowdstrike", "sentinel one", "sentinelone", "carbon black",
    "defender", "edr", "endpoint detection", "cylance",
    "malwarebytes", "sophos", "symantec", "trend micro",
    "process create", "process_create", "sysmon",
  ]);
  const edrScore = edrCount >= 200 ? 12 : edrCount >= 50 ? 8 : edrCount >= 10 ? 5 : edrCount > 0 ? 3 : 0;

  if (edrScore < 12) {
    gaps.push({
      pillar: "device",
      issue: edrCount === 0
        ? "No endpoint detection & response (EDR) telemetry detected"
        : "Incomplete EDR coverage across endpoints",
      recommendation: "Deploy EDR agents on all endpoints and forward telemetry to ExSIEM. Enable Sysmon for Windows process logging.",
      impact: edrCount === 0 ? "high" : "medium",
    });
    improvements.push({
      pillar: "device",
      action: "Deploy EDR and forward telemetry",
      estimatedScoreGain: 12 - edrScore,
      effort: "high",
      description: "Full EDR deployment with ExSIEM integration is the highest-impact device security action. Crowdstrike, SentinelOne, or Windows Defender ATP all integrate well.",
    });
  }

  // Device compliance (up to 8 pts)
  const complianceCount = await countMatchingLogs(tenantId, [
    "compliance", "device health", "posture", "patch", "vulnerability",
    "mdm", "intune", "jamf", "device management", "certificate",
  ]);
  const complianceScore = complianceCount >= 50 ? 8 : complianceCount >= 10 ? 5 : complianceCount > 0 ? 3 : 0;

  if (complianceScore < 8) {
    gaps.push({
      pillar: "device",
      issue: "Device compliance and patch status not consistently logged",
      recommendation: "Integrate MDM (Intune, Jamf) or vulnerability scanner events into ExSIEM for device health tracking.",
      impact: "medium",
    });
  }

  return {
    score: Math.min(PILLAR_MAX.device, edrScore + complianceScore),
    gaps,
    improvements,
  };
}

/**
 * NETWORK PILLAR (max 20 pts)
 * Evidence: Firewall block events, micro-segmentation logs, east-west traffic
 */
async function scoreNetwork(tenantId: string): Promise<{ score: number; gaps: Gap[]; improvements: Improvement[] }> {
  const gaps: Gap[] = [];
  const improvements: Improvement[] = [];

  // Firewall blocking (up to 8 pts)
  const firewallCount = await countMatchingLogs(tenantId, [
    "firewall", "blocked", "deny", "iptables", "palo alto",
    "fortinet", "checkpoint", "cisco asa", "juniper",
    "ngfw", "packet filter", "acl",
  ]);
  const firewallScore = firewallCount >= 500 ? 8 : firewallCount >= 100 ? 6 : firewallCount >= 20 ? 3 : firewallCount > 0 ? 1 : 0;

  if (firewallScore < 8) {
    gaps.push({
      pillar: "network",
      issue: firewallCount === 0
        ? "No firewall event logs detected"
        : "Limited firewall event coverage",
      recommendation: "Forward firewall logs (blocked/allowed traffic) to ExSIEM. Ensure deny rules are logging all blocked connections.",
      impact: firewallCount === 0 ? "high" : "medium",
    });
    improvements.push({
      pillar: "network",
      action: "Integrate firewall telemetry",
      estimatedScoreGain: 8 - firewallScore,
      effort: "low",
      description: "Configure syslog export from your firewall to ExSIEM. Palo Alto, Fortinet, and Cisco ASA all support ExSIEM syslog ingestion.",
    });
  }

  // Micro-segmentation evidence (up to 7 pts)
  const segmentCount = await countMatchingLogs(tenantId, [
    "segment", "vlan", "vxlan", "microsegment", "micro-segment",
    "zero trust network", "east.west", "lateral", "dmz",
    "network policy", "calico", "cilium", "nsxt",
  ]);
  const segmentScore = segmentCount >= 50 ? 7 : segmentCount >= 10 ? 4 : segmentCount > 0 ? 2 : 0;

  if (segmentScore < 7) {
    gaps.push({
      pillar: "network",
      issue: "Limited micro-segmentation or network policy enforcement evidence",
      recommendation: "Implement network micro-segmentation and log policy enforcement events. Consider VMware NSX-T, Calico, or Cilium for Kubernetes environments.",
      impact: "medium",
    });
  }

  // East-west monitoring (up to 5 pts)
  const eastWestCount = await countMatchingLogs(tenantId, [
    "netflow", "ipfix", "flow", "internal traffic",
    "east-west", "lateral movement", "network tap",
  ]);
  const ewScore = eastWestCount >= 100 ? 5 : eastWestCount >= 20 ? 3 : eastWestCount > 0 ? 1 : 0;

  if (ewScore < 5) {
    gaps.push({
      pillar: "network",
      issue: "Insufficient east-west (internal) network traffic monitoring",
      recommendation: "Deploy NetFlow/IPFIX collectors for internal network visibility. ExSIEM has a built-in NetFlow collector on UDP port 2055.",
      impact: "medium",
    });
    improvements.push({
      pillar: "network",
      action: "Enable NetFlow collection for east-west visibility",
      estimatedScoreGain: 5 - ewScore,
      effort: "medium",
      description: "Configure routers/switches to export NetFlow/IPFIX to ExSIEM's UDP port 2055. This immediately improves lateral movement detection.",
    });
  }

  return {
    score: Math.min(PILLAR_MAX.network, firewallScore + segmentScore + ewScore),
    gaps,
    improvements,
  };
}

/**
 * APPLICATION PILLAR (max 15 pts)
 * Evidence: WAF events, API security logs, access control logs
 */
async function scoreApplication(tenantId: string): Promise<{ score: number; gaps: Gap[]; improvements: Improvement[] }> {
  const gaps: Gap[] = [];
  const improvements: Improvement[] = [];

  // WAF coverage (up to 8 pts)
  const wafCount = await countMatchingLogs(tenantId, [
    "waf", "web application firewall", "modsecurity",
    "cloudflare", "aws waf", "imperva", "f5 asm",
    "blocked request", "xss", "sql injection", "owasp",
  ]);
  const wafScore = wafCount >= 100 ? 8 : wafCount >= 20 ? 5 : wafCount > 0 ? 3 : 0;

  if (wafScore < 8) {
    gaps.push({
      pillar: "application",
      issue: wafCount === 0
        ? "No Web Application Firewall (WAF) events detected"
        : "Limited WAF coverage or logging",
      recommendation: "Deploy a WAF in front of web applications and forward block/alert events to ExSIEM.",
      impact: wafCount === 0 ? "high" : "medium",
    });
    improvements.push({
      pillar: "application",
      action: "Deploy WAF and integrate logs",
      estimatedScoreGain: 8 - wafScore,
      effort: "high",
      description: "A WAF protects web applications from OWASP Top 10 attacks. Cloudflare, AWS WAF, and ModSecurity all integrate with ExSIEM.",
    });
  }

  // API security (up to 4 pts)
  const apiCount = await countMatchingLogs(tenantId, [
    "api gateway", "kong", "apigee", "rate limit", "api key",
    "bearer token", "jwt", "oauth2", "api security",
  ]);
  const apiScore = apiCount >= 50 ? 4 : apiCount >= 10 ? 2 : apiCount > 0 ? 1 : 0;

  if (apiScore < 4) {
    gaps.push({
      pillar: "application",
      issue: "Limited API security and gateway logging",
      recommendation: "Integrate API gateway logs (Kong, Apigee, AWS API Gateway) to monitor API access patterns and rate limiting.",
      impact: "low",
    });
  }

  // Least-privilege access (up to 3 pts)
  const accessCount = await countMatchingLogs(tenantId, [
    "access denied", "permission denied", "unauthorized", "403",
    "rbac", "least privilege", "access control", "acl denied",
  ]);
  const accessScore = accessCount >= 20 ? 3 : accessCount > 0 ? 1 : 0;

  return {
    score: Math.min(PILLAR_MAX.application, wafScore + apiScore + accessScore),
    gaps,
    improvements,
  };
}

/**
 * DATA PILLAR (max 10 pts)
 * Evidence: DLP events, CASB logs, encryption/TLS events
 */
async function scoreData(tenantId: string): Promise<{ score: number; gaps: Gap[]; improvements: Improvement[] }> {
  const gaps: Gap[] = [];
  const improvements: Improvement[] = [];

  // DLP evidence (up to 5 pts)
  const dlpCount = await countMatchingLogs(tenantId, [
    "dlp", "data loss", "data leakage", "exfiltration",
    "sensitive data", "pii detected", "policy violation",
    "symantec dlp", "forcepoint", "microsoft purview",
  ]);
  const dlpScore = dlpCount >= 20 ? 5 : dlpCount >= 5 ? 3 : dlpCount > 0 ? 1 : 0;

  if (dlpScore < 5) {
    gaps.push({
      pillar: "data",
      issue: dlpCount === 0
        ? "No Data Loss Prevention (DLP) telemetry detected"
        : "Limited DLP coverage",
      recommendation: "Deploy DLP tools (Microsoft Purview, Symantec DLP, Forcepoint) and forward policy violation events to ExSIEM.",
      impact: dlpCount === 0 ? "high" : "medium",
    });
    improvements.push({
      pillar: "data",
      action: "Implement DLP and CASB integration",
      estimatedScoreGain: 5 - dlpScore,
      effort: "high",
      description: "DLP tools monitor and control data flows to prevent sensitive data exfiltration. Microsoft Purview DLP integrates natively with M365 logs.",
    });
  }

  // CASB / data classification (up to 3 pts)
  const casbCount = await countMatchingLogs(tenantId, [
    "casb", "cloud access", "shadow it", "sanctioned",
    "unsanctioned", "data classification", "sensitivity label",
  ]);
  const casbScore = casbCount >= 10 ? 3 : casbCount > 0 ? 1 : 0;

  if (casbScore < 3) {
    gaps.push({
      pillar: "data",
      issue: "No CASB or cloud data classification events detected",
      recommendation: "Deploy a CASB solution (Netskope, Zscaler CASB, Microsoft Defender for Cloud Apps) to monitor cloud data access.",
      impact: "medium",
    });
  }

  // Encryption in transit (up to 2 pts)
  const tlsCount = await countMatchingLogs(tenantId, [
    "tls", "ssl", "https", "certificate", "encryption",
    "tls 1.3", "tls 1.2",
  ]);
  const tlsScore = tlsCount >= 50 ? 2 : tlsCount > 0 ? 1 : 0;

  return {
    score: Math.min(PILLAR_MAX.data, dlpScore + casbScore + tlsScore),
    gaps,
    improvements,
  };
}

/**
 * VISIBILITY & ANALYTICS PILLAR (max 10 pts)
 * Evidence: SIEM coverage (running ExSIEM = automatic credit), UEBA, log completeness
 */
async function scoreVisibility(tenantId: string): Promise<{ score: number; gaps: Gap[]; improvements: Improvement[] }> {
  const gaps: Gap[] = [];
  const improvements: Improvement[] = [];

  // Running ExSIEM = automatic 3 pts for SIEM coverage
  const siemBaseScore = 3;

  // Active log sources (up to 3 pts)
  const activeSources = await countActiveSources(tenantId, 7);
  const sourcesScore = activeSources >= 10 ? 3 : activeSources >= 5 ? 2 : activeSources >= 2 ? 1 : 0;

  if (sourcesScore < 3) {
    gaps.push({
      pillar: "visibility",
      issue: `Only ${activeSources} active log source(s) detected in the last 7 days`,
      recommendation: "Connect more log sources to ExSIEM: firewalls, servers, cloud platforms, applications. The more sources, the better the detection coverage.",
      impact: activeSources <= 1 ? "high" : "medium",
    });
    improvements.push({
      pillar: "visibility",
      action: `Add ${Math.max(0, 10 - activeSources)} more log sources`,
      estimatedScoreGain: 3 - sourcesScore,
      effort: "medium",
      description: "Each additional log source increases detection surface. Priority order: firewalls > endpoints > servers > applications.",
    });
  }

  // Active detection rules (up to 2 pts)
  const activeRules = await countAlertRules(tenantId);
  const rulesScore = activeRules >= 20 ? 2 : activeRules >= 5 ? 1 : 0;

  if (rulesScore < 2) {
    gaps.push({
      pillar: "visibility",
      issue: `Only ${activeRules} active detection/correlation rules`,
      recommendation: "Create or activate more detection rules. ExSIEM includes out-of-box rules — ensure they are enabled.",
      impact: "low",
    });
  }

  // UEBA evidence (up to 2 pts)
  const uebaCount = await countMatchingLogs(tenantId, [
    "anomaly", "ueba", "behavioral", "baseline", "deviation",
    "unusual", "impossible travel",
  ]);
  const uebaScore = uebaCount >= 10 ? 2 : uebaCount > 0 ? 1 : 0;

  if (uebaScore < 2) {
    improvements.push({
      pillar: "visibility",
      action: "Ensure UEBA engine has sufficient baseline data",
      estimatedScoreGain: 2 - uebaScore,
      effort: "low",
      description: "ExSIEM's UEBA engine needs 14+ days of data and 100+ events per entity to produce baselines. Continue ingesting logs to unlock UEBA detections.",
    });
  }

  return {
    score: Math.min(PILLAR_MAX.visibility, siemBaseScore + sourcesScore + rulesScore + uebaScore),
    gaps,
    improvements,
  };
}

// ── Maturity Level ─────────────────────────────────────────────────────────────

function getMaturityLevel(score: number): "initial" | "advanced" | "optimal" {
  if (score >= 71) return "optimal";
  if (score >= 41) return "advanced";
  return "initial";
}

// ── Main Assessment ───────────────────────────────────────────────────────────

export async function assessZeroTrust(tenantId: string): Promise<AssessmentResult> {
  log.info("Running Zero Trust assessment", { tenantId });

  const [identity, device, network, application, data, visibility] = await Promise.all([
    scoreIdentity(tenantId),
    scoreDevice(tenantId),
    scoreNetwork(tenantId),
    scoreApplication(tenantId),
    scoreData(tenantId),
    scoreVisibility(tenantId),
  ]);

  const pillarScores: PillarScores = {
    identity: identity.score,
    device: device.score,
    network: network.score,
    application: application.score,
    data: data.score,
    visibility: visibility.score,
  };

  const overallScore =
    pillarScores.identity +
    pillarScores.device +
    pillarScores.network +
    pillarScores.application +
    pillarScores.data +
    pillarScores.visibility;

  const maturityLevel = getMaturityLevel(overallScore);

  const allGaps: Gap[] = [
    ...identity.gaps,
    ...device.gaps,
    ...network.gaps,
    ...application.gaps,
    ...data.gaps,
    ...visibility.gaps,
  ].sort((a, b) => {
    const order = { high: 0, medium: 1, low: 2 };
    return order[a.impact] - order[b.impact];
  });

  const allImprovements: Improvement[] = [
    ...identity.improvements,
    ...device.improvements,
    ...network.improvements,
    ...application.improvements,
    ...data.improvements,
    ...visibility.improvements,
  ].sort((a, b) => b.estimatedScoreGain - a.estimatedScoreGain);

  // Persist assessment
  const result = await db.execute(sql`
    INSERT INTO zero_trust_assessments (
      id, tenant_id, assessed_at, overall_score, maturity_level,
      pillar_scores, gaps, improvements, created_at
    ) VALUES (
      gen_random_uuid(), ${tenantId}, NOW(),
      ${overallScore}, ${maturityLevel},
      ${JSON.stringify(pillarScores)}::jsonb,
      ${JSON.stringify(allGaps)}::jsonb,
      ${JSON.stringify(allImprovements)}::jsonb,
      NOW()
    )
    RETURNING *
  `);

  const row = result.rows?.[0] as any;

  log.info("Zero Trust assessment complete", {
    tenantId,
    overallScore,
    maturityLevel,
    gaps: allGaps.length,
  });

  return {
    id: row.id,
    tenantId: row.tenant_id,
    assessedAt: new Date(row.assessed_at),
    overallScore,
    maturityLevel,
    pillarScores,
    gaps: allGaps,
    improvements: allImprovements,
    createdAt: new Date(row.created_at),
  };
}

// ── Public Query API ──────────────────────────────────────────────────────────

export async function getLatestAssessment(tenantId: string): Promise<AssessmentResult | null> {
  const result = await db.execute(sql`
    SELECT * FROM zero_trust_assessments
    WHERE tenant_id = ${tenantId}
    ORDER BY assessed_at DESC
    LIMIT 1
  `);

  if (!result.rows?.length) return null;

  const row = result.rows[0] as any;
  return {
    id: row.id,
    tenantId: row.tenant_id,
    assessedAt: new Date(row.assessed_at),
    overallScore: parseFloat(row.overall_score),
    maturityLevel: row.maturity_level,
    pillarScores: typeof row.pillar_scores === "string"
      ? JSON.parse(row.pillar_scores)
      : row.pillar_scores,
    gaps: typeof row.gaps === "string" ? JSON.parse(row.gaps) : row.gaps,
    improvements: typeof row.improvements === "string"
      ? JSON.parse(row.improvements)
      : row.improvements,
    createdAt: new Date(row.created_at),
  };
}

export async function getAllAssessments(tenantId: string): Promise<AssessmentResult[]> {
  const result = await db.execute(sql`
    SELECT * FROM zero_trust_assessments
    WHERE tenant_id = ${tenantId}
    ORDER BY assessed_at DESC
    LIMIT 52
  `);

  return (result.rows ?? []).map((row: any) => ({
    id: row.id,
    tenantId: row.tenant_id,
    assessedAt: new Date(row.assessed_at),
    overallScore: parseFloat(row.overall_score),
    maturityLevel: row.maturity_level,
    pillarScores: typeof row.pillar_scores === "string"
      ? JSON.parse(row.pillar_scores)
      : row.pillar_scores,
    gaps: typeof row.gaps === "string" ? JSON.parse(row.gaps) : row.gaps,
    improvements: typeof row.improvements === "string"
      ? JSON.parse(row.improvements)
      : row.improvements,
    createdAt: new Date(row.created_at),
  }));
}

// ── Periodic Scheduler (weekly) ───────────────────────────────────────────────

let scheduleTimer: NodeJS.Timeout | null = null;
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;

export function startZeroTrustScheduler(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopZeroTrustScheduler can only clear the most-recent handle.
  if (scheduleTimer) return;
  ensureTableExists().then(() => {
    // Re-check after the async table init: two synchronous start calls both
    // pass the guard above (the timer only exists once init resolves).
    if (scheduleTimer) return;
    async function cycle() {
      try {
        const allTenants = takeCapped(
          await db.select({ id: tenants.id }).from(tenants).limit(probe(1000)),
          1000, "zero-trust:tenants", "tenant",
        );
        for (const tenant of allTenants) {
          try {
            const assessment = await assessZeroTrust(tenant.id);
            log.info(`Weekly Zero Trust assessment complete for tenant ${tenant.id}: score=${assessment.overallScore} maturity=${assessment.maturityLevel}`);
          } catch (err: any) {
            const _c = err?.cause?.message ?? '';
            log.error(`Zero Trust assessment failed for tenant ${tenant.id}: ${err?.message ?? String(err)}${_c ? ` | cause: ${_c}` : ''}`, { stack: err?.stack });
          }
        }
      } catch (err: any) {
        log.error(`Zero Trust scheduler cycle error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      }
    }

    // First assessment after 2 minutes, then weekly
    setTimeout(cycle, 2 * 60 * 1000).unref();
    scheduleTimer = setInterval(cycle, WEEK_MS);
    scheduleTimer.unref();

    log.info("Zero Trust posture scheduler started (weekly assessment cycle)");
  }).catch((err: any) => {
    log.error(`Failed to initialize Zero Trust scheduler: ${err?.message ?? String(err)}`, { stack: err?.stack });
  });
}

export function stopZeroTrustScheduler(): void {
  if (scheduleTimer) { clearInterval(scheduleTimer); scheduleTimer = null; }
}
