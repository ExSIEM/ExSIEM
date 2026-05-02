/**
 * ExSIEM Out-of-Box SOAR Playbooks v0.1.0
 *
 * Seeds the database with production-ready SOAR playbooks on first startup.
 * Each playbook includes structured steps covering detection, containment,
 * investigation, remediation, and notification phases.
 */

import { db } from "./db";
import { createChildLogger } from "./logger";
const pbLog = createChildLogger("playbooks");
import { soarPlaybooks, soarPlaybookSteps, tenants } from "@shared/schema";
import { eq, sql } from "drizzle-orm";

interface SeedStep {
  name: string;
  description?: string;
  actionType: string;
  actionConfig: Record<string, any>;
  onSuccess?: string;
  onFailure?: string;
  timeoutSeconds?: number;
  isParallel?: boolean;
}

interface SeedPlaybook {
  name: string;
  description: string;
  category: string;
  triggerType: string;
  triggerConditions?: Record<string, any>;
  priority: number;
  requiresApproval: boolean;
  estimatedDuration: number;
  tags: string[];
  steps: SeedStep[];
}

const OUT_OF_BOX_PLAYBOOKS: SeedPlaybook[] = [
  // ── 1. Brute Force Response ────────────────────────────────────────────
  {
    name: "Brute Force Response",
    description: "Automated response to brute force attacks: block source IP, alert SOC, and optionally disable targeted account",
    category: "threat_containment",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "Brute Force", minSeverity: "high" },
    priority: 8,
    requiresApproval: false,
    estimatedDuration: 120,
    tags: ["brute-force", "credential-attack", "automated"],
    steps: [
      {
        name: "Enrich Source IP",
        description: "Gather threat intelligence on the attacking IP address",
        actionType: "enrichment",
        actionConfig: { enrichmentType: "ip_reputation", field: "sourceIp" },
        onSuccess: "continue",
        onFailure: "continue",
        timeoutSeconds: 30,
      },
      {
        name: "Query Recent Login Failures",
        description: "Count total failed logins from this IP in the last hour",
        actionType: "query_logs",
        actionConfig: {
          query: "level:warn AND (failed OR invalid) AND login",
          timeRange: "1h",
          groupBy: "sourceIp",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block Source IP",
        description: "Add source IP to firewall blocklist",
        actionType: "block_ip",
        actionConfig: { duration: "24h", reason: "Brute force attack detected", addToWatchlist: true },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify SOC Team",
        description: "Send alert to SOC team via notification channel",
        actionType: "send_notification",
        actionConfig: {
          channel: "soc_email",
          subject: "Brute Force Attack Blocked",
          template: "brute_force_blocked",
          severity: "high",
        },
        onSuccess: "continue",
        onFailure: "continue",
        isParallel: true,
      },
      {
        name: "Create Ticket",
        description: "Create an incident ticket for tracking",
        actionType: "create_ticket",
        actionConfig: {
          title: "Brute Force Attack - IP Blocked",
          priority: "high",
          assignTo: "soc-tier1",
          tags: ["brute-force", "auto-blocked"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 2. Malware / Ransomware Response ──────────────────────────────────
  {
    name: "Malware Incident Response",
    description: "Comprehensive malware response: isolate infected host, collect forensic data, preserve evidence, notify stakeholders",
    category: "incident_response",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "Malware", minSeverity: "high" },
    priority: 10,
    requiresApproval: false,
    estimatedDuration: 600,
    tags: ["malware", "ransomware", "containment", "forensics"],
    steps: [
      {
        name: "Enrich Malware Indicators",
        description: "Look up file hashes, IPs, and domains in threat intelligence feeds",
        actionType: "enrichment",
        actionConfig: { enrichmentType: "malware_hash,ip_reputation,domain_reputation", multiField: true },
        onSuccess: "continue",
        onFailure: "continue",
        timeoutSeconds: 60,
      },
      {
        name: "Collect Host Artifacts",
        description: "Query logs for recent process execution, network connections, file activity on infected host",
        actionType: "query_logs",
        actionConfig: {
          query: "sourceIp:$host AND (process OR network OR file)",
          timeRange: "4h",
          limit: 1000,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Isolate Infected Host",
        description: "Network-isolate the affected endpoint to prevent lateral spread",
        actionType: "isolate_host",
        actionConfig: { reason: "Malware infection confirmed", preserveLogging: true, allowSOCAccess: true },
        onSuccess: "continue",
        onFailure: "continue",
        timeoutSeconds: 60,
      },
      {
        name: "Block Malware C2 IPs and Domains",
        description: "Block all known C2 infrastructure from threat intel enrichment",
        actionType: "block_ip",
        actionConfig: { source: "enrichment_result", duration: "permanent", reason: "Malware C2 infrastructure" },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify Security Team — Critical",
        description: "Page on-call security engineer with full incident details",
        actionType: "send_notification",
        actionConfig: {
          channel: "pagerduty,soc_email,slack",
          subject: "CRITICAL: Malware Infection — Host Isolated",
          severity: "critical",
          includeArtifacts: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
        isParallel: true,
      },
      {
        name: "Create High-Priority Incident Ticket",
        description: "Create P1 incident ticket with all collected forensic data",
        actionType: "create_ticket",
        actionConfig: {
          title: "Malware Infection - Host Isolated",
          priority: "critical",
          assignTo: "security-incident-response",
          tags: ["malware", "p1", "isolated"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Wait for IR Team Acknowledgment",
        description: "Pause for 15 minutes to allow IR team to acknowledge and take over",
        actionType: "wait",
        actionConfig: { durationSeconds: 900, waitFor: "acknowledgment" },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 3. Phishing Response ───────────────────────────────────────────────
  {
    name: "Phishing Incident Response",
    description: "Response to phishing campaigns: identify affected users, block sender domains, quarantine emails, reset credentials",
    category: "incident_response",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "Phishing", minSeverity: "medium" },
    priority: 8,
    requiresApproval: true,
    estimatedDuration: 300,
    tags: ["phishing", "email", "credential-theft"],
    steps: [
      {
        name: "Query Affected Users",
        description: "Find all users who received or clicked the phishing link",
        actionType: "query_logs",
        actionConfig: {
          query: "email.subject:$phishing_subject OR url:$phishing_url",
          timeRange: "24h",
          groupBy: "user",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Enrich Phishing URL",
        description: "Check URL reputation and extract indicators",
        actionType: "enrichment",
        actionConfig: { enrichmentType: "url_reputation,domain_reputation", field: "phishingUrl" },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block Sender Domain",
        description: "Add phishing sender domain to email blocklist",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/email/block-domain",
          method: "POST",
          payload: { domain: "$sender_domain", reason: "Phishing campaign" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Force MFA Re-enrollment for Affected Users",
        description: "Require all potentially compromised users to re-enroll MFA",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/users/require-mfa-reenroll",
          method: "POST",
          payload: { users: "$affected_users", reason: "Phishing exposure" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify Affected Users",
        description: "Send security awareness notification to users who interacted with phishing email",
        actionType: "send_notification",
        actionConfig: {
          recipients: "$affected_users",
          channel: "user_email",
          subject: "Security Alert: Potential Phishing Email Detected",
          template: "phishing_user_notice",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create Phishing Incident Ticket",
        description: "Log phishing incident for tracking and compliance reporting",
        actionType: "create_ticket",
        actionConfig: {
          title: "Phishing Campaign - User Notification Sent",
          priority: "high",
          tags: ["phishing", "email-security"],
          includeUserList: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 4. Privileged Access Abuse ─────────────────────────────────────────
  {
    name: "Privileged Access Abuse Investigation",
    description: "Investigate suspicious privileged access: collect activity logs, verify legitimacy, escalate if unauthorized",
    category: "investigation",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "Privilege Abuse", minSeverity: "high" },
    priority: 7,
    requiresApproval: false,
    estimatedDuration: 240,
    tags: ["privilege-escalation", "insider-threat", "investigation"],
    steps: [
      {
        name: "Query User Activity History",
        description: "Retrieve all actions taken by the account in the last 24 hours",
        actionType: "query_logs",
        actionConfig: {
          query: "user:$flagged_user",
          timeRange: "24h",
          limit: 500,
          sortBy: "timestamp",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Check User Account Status",
        description: "Verify if account is active, role, and last password change",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/users/$user_id",
          method: "GET",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Check for Concurrent Sessions",
        description: "Identify if user has active sessions from multiple locations simultaneously",
        actionType: "query_logs",
        actionConfig: {
          query: "user:$flagged_user AND session.created",
          timeRange: "1h",
          groupBy: "sourceIp",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify User Manager",
        description: "Notify the user's manager about the suspicious privileged activity",
        actionType: "send_notification",
        actionConfig: {
          channel: "manager_email",
          subject: "Security Review: Privileged Access Activity for $user",
          template: "privilege_review",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create Investigation Ticket",
        description: "Open investigation ticket with all gathered evidence",
        actionType: "create_ticket",
        actionConfig: {
          title: "Privileged Access Abuse Investigation - $user",
          priority: "high",
          assignTo: "soc-tier2",
          tags: ["privilege-abuse", "investigation", "requires-review"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 5. Data Exfiltration Response ──────────────────────────────────────
  {
    name: "Data Exfiltration Response",
    description: "Respond to detected data exfiltration: block outbound transfer, collect evidence, notify DLP and compliance teams",
    category: "incident_response",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "Data Exfiltration", minSeverity: "high" },
    priority: 10,
    requiresApproval: false,
    estimatedDuration: 360,
    tags: ["data-loss", "exfiltration", "dlp", "compliance"],
    steps: [
      {
        name: "Identify Exfiltration Destination",
        description: "Enrich destination IP/domain with threat intel and geolocation",
        actionType: "enrichment",
        actionConfig: { enrichmentType: "ip_reputation,domain_reputation,geoip", field: "destinationIp" },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Query Exfiltration Volume",
        description: "Calculate total data volume transferred by the source account/IP",
        actionType: "query_logs",
        actionConfig: {
          query: "user:$user AND (upload OR export OR download OR transfer)",
          timeRange: "24h",
          aggregate: "sum:bytes_transferred",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block Destination IP",
        description: "Block outbound connections to the exfiltration destination",
        actionType: "block_ip",
        actionConfig: { direction: "outbound", reason: "Data exfiltration destination", duration: "permanent" },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Suspend User Account",
        description: "Temporarily suspend the user account pending investigation",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/users/$user_id/suspend",
          method: "POST",
          payload: { reason: "Data exfiltration investigation", duration: "temporary" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify DLP and Compliance Team",
        description: "Alert DLP, compliance, and legal teams of potential data breach",
        actionType: "send_notification",
        actionConfig: {
          channel: "dlp_email,compliance_email,legal_email",
          subject: "URGENT: Potential Data Exfiltration Detected",
          template: "data_exfiltration_alert",
          severity: "critical",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create P1 Incident Ticket",
        description: "Create high-priority incident for data breach tracking and compliance",
        actionType: "create_ticket",
        actionConfig: {
          title: "Data Exfiltration Incident",
          priority: "critical",
          assignTo: "security-incident-response",
          notifyManagement: true,
          tags: ["data-breach", "compliance", "p1"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 6. Compromised Credential Response ─────────────────────────────────
  {
    name: "Compromised Credential Response",
    description: "Respond to credential compromise: force password reset, revoke all sessions, enable additional MFA, notify user",
    category: "incident_response",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "Credential Attack", minSeverity: "high" },
    priority: 9,
    requiresApproval: false,
    estimatedDuration: 180,
    tags: ["credential", "account-compromise", "password-reset"],
    steps: [
      {
        name: "Verify Compromise Indicators",
        description: "Query recent login events for anomalies (new location, device, time)",
        actionType: "query_logs",
        actionConfig: {
          query: "user:$user AND (login OR session.created)",
          timeRange: "24h",
          enrichGeoip: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Revoke All Active Sessions",
        description: "Immediately terminate all active sessions for the compromised account",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/users/$user_id/revoke-sessions",
          method: "POST",
          payload: { reason: "Credential compromise suspected" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Force Password Reset",
        description: "Require immediate password reset on next login",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/users/$user_id/force-password-reset",
          method: "POST",
          payload: { sendEmail: true, reason: "Security incident" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Enable Elevated MFA",
        description: "Require hardware token or app-based MFA (not SMS) for this account",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/users/$user_id/elevate-mfa",
          method: "POST",
          payload: { mfaLevel: "hardware_preferred" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify User and Manager",
        description: "Inform the user and their manager of the account security action",
        actionType: "send_notification",
        actionConfig: {
          recipients: ["$user_email", "$manager_email"],
          channel: "email",
          subject: "Account Security Action Required",
          template: "credential_compromise_notice",
        },
        onSuccess: "continue",
        onFailure: "continue",
        isParallel: true,
      },
      {
        name: "Create Security Incident Ticket",
        description: "Track credential compromise and remediation steps",
        actionType: "create_ticket",
        actionConfig: {
          title: "Compromised Credential - Account Secured: $user",
          priority: "high",
          tags: ["credential-compromise", "account-security"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 7. C2 / Beaconing Response ──────────────────────────────────────────
  {
    name: "Command & Control Beaconing Response",
    description: "Respond to detected C2 communication: isolate host, collect network artifacts, block C2 infrastructure, notify SOC",
    category: "threat_containment",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "C2 Communication", minSeverity: "critical" },
    priority: 10,
    requiresApproval: false,
    estimatedDuration: 300,
    tags: ["c2", "malware", "beaconing", "containment"],
    steps: [
      {
        name: "Enrich C2 Infrastructure",
        description: "Look up C2 IPs and domains in threat intelligence",
        actionType: "enrichment",
        actionConfig: { enrichmentType: "ip_reputation,domain_reputation,malware_family", multiField: true },
        onSuccess: "continue",
        onFailure: "continue",
        timeoutSeconds: 45,
      },
      {
        name: "Query All Hosts Communicating with C2",
        description: "Find all internal hosts that have communicated with the C2 server",
        actionType: "query_logs",
        actionConfig: {
          query: "destinationIp:$c2_ip OR domain:$c2_domain",
          timeRange: "7d",
          groupBy: "sourceIp",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Isolate Beaconing Host",
        description: "Network-isolate the host to prevent further C2 communication",
        actionType: "isolate_host",
        actionConfig: { reason: "C2 communication detected", preserveForensics: true },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block All C2 Infrastructure",
        description: "Block all identified C2 IPs and domains at the perimeter",
        actionType: "block_ip",
        actionConfig: { source: "enrichment_result", duration: "permanent", reason: "C2 infrastructure" },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Critical Alert — SOC and CISO",
        description: "Immediately notify SOC team and CISO of active C2 communication",
        actionType: "send_notification",
        actionConfig: {
          channel: "pagerduty,soc_email,ciso_email",
          subject: "CRITICAL: Active C2 Communication Detected and Contained",
          severity: "critical",
          includeArtifacts: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create P1 IR Ticket",
        description: "Create critical incident ticket for formal IR process",
        actionType: "create_ticket",
        actionConfig: {
          title: "Active C2 Communication — Host Isolated",
          priority: "critical",
          assignTo: "security-incident-response",
          tags: ["c2", "malware", "p1", "isolated"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 8. Insider Threat Investigation ────────────────────────────────────
  {
    name: "Insider Threat Investigation",
    description: "Investigate potential insider threat: collect user activity, review access patterns, notify HR and security management",
    category: "investigation",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "Insider Threat", minSeverity: "medium" },
    priority: 7,
    requiresApproval: true,
    estimatedDuration: 600,
    tags: ["insider-threat", "user-activity", "hr-notification"],
    steps: [
      {
        name: "Collect 30-Day User Activity",
        description: "Retrieve comprehensive user activity logs for the past 30 days",
        actionType: "query_logs",
        actionConfig: {
          query: "user:$flagged_user",
          timeRange: "30d",
          limit: 10000,
          includeTypes: ["login", "file_access", "data_export", "permission_change"],
        },
        onSuccess: "continue",
        onFailure: "continue",
        timeoutSeconds: 120,
      },
      {
        name: "Analyze Access Pattern",
        description: "Query for unusual access patterns: off-hours, large downloads, sensitive data access",
        actionType: "query_logs",
        actionConfig: {
          query: "user:$flagged_user AND (sensitive_data OR classified OR bulk_download OR off_hours)",
          timeRange: "30d",
          aggregate: "count_by_day",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Check Active Entitlements",
        description: "Review all current system and data access permissions for the user",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/users/$user_id/entitlements",
          method: "GET",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify HR and Legal (Confidential)",
        description: "Alert HR and Legal about potential insider threat investigation",
        actionType: "send_notification",
        actionConfig: {
          channel: "hr_email,legal_email",
          subject: "CONFIDENTIAL: Insider Threat Investigation Initiated",
          template: "insider_threat_hr_notice",
          confidential: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create Confidential Investigation Ticket",
        description: "Open sensitive investigation ticket (restricted access)",
        actionType: "create_ticket",
        actionConfig: {
          title: "Insider Threat Investigation",
          priority: "high",
          restricted: true,
          assignTo: "security-management",
          tags: ["insider-threat", "confidential", "hr-involved"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 9. Vulnerability Exploitation Response ──────────────────────────────
  {
    name: "Vulnerability Exploitation Response",
    description: "Respond to active exploitation attempts: check patch status, rate-limit attacker, notify patch management",
    category: "incident_response",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "Web Attack", minSeverity: "high" },
    priority: 8,
    requiresApproval: false,
    estimatedDuration: 240,
    tags: ["vulnerability", "exploitation", "patch-management"],
    steps: [
      {
        name: "Enrich Attacker IP",
        description: "Check attacker IP reputation and associated threat campaigns",
        actionType: "enrichment",
        actionConfig: { enrichmentType: "ip_reputation,threat_campaign,org_info", field: "sourceIp" },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Query Exploit Attempts Volume",
        description: "Count total exploitation attempts from this source in the last 24 hours",
        actionType: "query_logs",
        actionConfig: {
          query: "sourceIp:$attacker_ip AND (exploit OR injection OR traversal OR overflow)",
          timeRange: "24h",
          aggregate: "count",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block Attacker IP",
        description: "Add attacker IP to WAF and firewall blocklist",
        actionType: "block_ip",
        actionConfig: { duration: "72h", reason: "Active exploitation attempt", addToThreatFeed: true },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Check Affected System Patch Level",
        description: "Verify current patch status of the targeted system",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/assets/$target_asset/patch-status",
          method: "GET",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify Patch Management Team",
        description: "Alert patch management team to expedite patching of vulnerable system",
        actionType: "send_notification",
        actionConfig: {
          channel: "patch_mgmt_email,soc_email",
          subject: "Active Exploitation Attempt — Patch Required",
          template: "exploitation_patch_notice",
          severity: "high",
        },
        onSuccess: "continue",
        onFailure: "continue",
        isParallel: true,
      },
      {
        name: "Create Vulnerability Incident Ticket",
        description: "Track active exploitation and required remediation actions",
        actionType: "create_ticket",
        actionConfig: {
          title: "Active Exploitation Attempt - Patch Required",
          priority: "high",
          assignTo: "patch-management",
          tags: ["exploitation", "vulnerability", "requires-patching"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 10. Cloud Security Incident Response ────────────────────────────────
  {
    name: "Cloud Security Incident Response",
    description: "Respond to cloud security events: review IAM changes, remediate exposed resources, notify cloud security team",
    category: "incident_response",
    triggerType: "alert_based",
    triggerConditions: { alertCategory: "Cloud Security", minSeverity: "high" },
    priority: 9,
    requiresApproval: true,
    estimatedDuration: 480,
    tags: ["cloud", "aws", "azure", "gcp", "iam"],
    steps: [
      {
        name: "Collect Cloud Audit Logs",
        description: "Retrieve cloud provider audit logs (CloudTrail, Azure Activity Log) for incident context",
        actionType: "query_logs",
        actionConfig: {
          query: "source:cloudtrail OR source:azure_activity OR source:gcp_audit",
          timeRange: "24h",
          filter: "user:$actor_identity",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Identify Affected Resources",
        description: "Find all resources modified or accessed by the suspicious identity",
        actionType: "query_logs",
        actionConfig: {
          query: "actor:$actor_identity AND (modify OR create OR delete OR attach OR detach)",
          timeRange: "24h",
          groupBy: "resource_type",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Enrich Actor Identity",
        description: "Look up the cloud IAM identity and check for known threat associations",
        actionType: "enrichment",
        actionConfig: { enrichmentType: "iam_profile,ip_reputation,threat_actor", multiField: true },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Revoke Suspicious Access Keys",
        description: "Revoke cloud access keys associated with the suspicious activity",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/cloud/iam/revoke-keys",
          method: "POST",
          payload: { identity: "$actor_identity", reason: "Security incident investigation" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Snapshot Affected Resources",
        description: "Take forensic snapshots of affected cloud resources before remediation",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/cloud/forensics/snapshot",
          method: "POST",
          payload: { resources: "$affected_resources" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Alert Cloud Security Team",
        description: "Notify cloud security and DevSecOps teams of the incident",
        actionType: "send_notification",
        actionConfig: {
          channel: "cloud_security_email,soc_email",
          subject: "Cloud Security Incident — IAM Keys Revoked",
          template: "cloud_security_incident",
          severity: "critical",
          includeResourceList: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create Cloud Incident Ticket",
        description: "Log cloud security incident for CSPM and compliance tracking",
        actionType: "create_ticket",
        actionConfig: {
          title: "Cloud Security Incident - Access Keys Revoked",
          priority: "critical",
          assignTo: "cloud-security-team",
          tags: ["cloud", "iam", "p1", "access-revoked"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 11. Ransomware Rapid Response ───────────────────────────────────────
  {
    name: "Ransomware Rapid Response",
    description: "Emergency response for active ransomware: mass host isolation, backup status check, executive notification, IR activation",
    category: "incident_response",
    triggerType: "alert_based",
    triggerConditions: { alertTitle: "Ransomware Indicator", minSeverity: "critical" },
    priority: 10,
    requiresApproval: false,
    estimatedDuration: 900,
    tags: ["ransomware", "emergency", "business-continuity", "executive-notification"],
    steps: [
      {
        name: "Declare Ransomware Incident",
        description: "Immediately create P0 incident and notify incident commander",
        actionType: "create_ticket",
        actionConfig: {
          title: "P0 RANSOMWARE INCIDENT - ACTIVE",
          priority: "critical",
          escalationLevel: "executive",
          assignTo: "incident-commander",
          tags: ["ransomware", "p0", "emergency", "business-continuity"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Page IR Team and Management",
        description: "Immediately page the entire incident response team and management chain",
        actionType: "send_notification",
        actionConfig: {
          channel: "pagerduty,sms,ciso_email,cto_email,soc_manager",
          subject: "P0 EMERGENCY: ACTIVE RANSOMWARE INFECTION",
          severity: "critical",
          template: "ransomware_emergency",
        },
        onSuccess: "continue",
        onFailure: "continue",
        isParallel: true,
      },
      {
        name: "Query All Potentially Infected Hosts",
        description: "Find all hosts showing ransomware indicators in last 4 hours",
        actionType: "query_logs",
        actionConfig: {
          query: "message:ransomware OR message:encrypted OR message:shadow_copy_deleted OR message:vssadmin",
          timeRange: "4h",
          groupBy: "sourceIp",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block Ransomware C2 Infrastructure",
        description: "Block all identified ransomware C2 IPs and payment portals",
        actionType: "block_ip",
        actionConfig: { source: "threat_intel_ransomware_feeds", duration: "permanent" },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Check Backup Integrity",
        description: "Verify backup status and identify last known-good backup point",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/backup/status",
          method: "GET",
          checkIntegrity: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
        isParallel: true,
      },
      {
        name: "Wait for IR Team Activation",
        description: "Hold automated actions and wait for IR team to assume command (10 min max)",
        actionType: "wait",
        actionConfig: { durationSeconds: 600, waitFor: "ir_team_acknowledgment" },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 12. SOC Daily Threat Summary ────────────────────────────────────────
  {
    name: "Daily SOC Threat Summary",
    description: "Automated daily security summary: collect top alerts, open incidents, threat intelligence updates, and send to SOC team",
    category: "notification",
    triggerType: "scheduled",
    triggerConditions: { schedule: "0 8 * * 1-5", timezone: "UTC" },
    priority: 3,
    requiresApproval: false,
    estimatedDuration: 60,
    tags: ["reporting", "daily-summary", "soc-briefing"],
    steps: [
      {
        name: "Query Top Alerts (24h)",
        description: "Retrieve top 20 critical and high severity alerts from the last 24 hours",
        actionType: "query_logs",
        actionConfig: {
          query: "severity:critical OR severity:high",
          timeRange: "24h",
          limit: 20,
          sortBy: "severity",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Query Open Incidents",
        description: "Get count and summary of all currently open security incidents",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/offenses",
          method: "GET",
          params: { status: "open,investigating" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Query UEBA Anomalies",
        description: "Retrieve new UEBA behavioral anomalies from the last 24 hours",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/ueba/anomalies",
          method: "GET",
          params: { status: "new", timeRange: "24h" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Send Daily SOC Briefing",
        description: "Email the compiled daily threat summary to the SOC team",
        actionType: "send_notification",
        actionConfig: {
          channel: "soc_email",
          subject: "Daily SOC Threat Summary - $date",
          template: "daily_soc_summary",
          includeMetrics: true,
          includeTopAlerts: true,
          includeAnomalies: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },
];

  // ── 13. DDoS Mitigation ──────────────────────────────────────────────────
  {
    name: "DDoS Mitigation",
    description: "Automated response to volumetric or application-layer DDoS attacks: traffic analysis, upstream provider notification, and rate limiting",
    category: "threat_containment",
    triggerType: "alert_based",
    triggerConditions: { alertCategories: ["dos", "network"], minSeverity: "high" },
    priority: 1,
    requiresApproval: false,
    estimatedDuration: 180,
    tags: ["ddos", "network", "availability", "mitigation"],
    steps: [
      {
        name: "Classify Attack Type",
        description: "Determine whether attack is volumetric, protocol, or application-layer",
        actionType: "query_logs",
        actionConfig: {
          query: "category:dos OR category:network_flood",
          timeRange: "15m",
          aggregations: ["sourceIp", "protocol", "port", "packetSize"],
          limit: 100,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Extract Top Attack Sources",
        description: "Identify the top N source IPs contributing to the attack",
        actionType: "query_logs",
        actionConfig: {
          query: "direction:inbound bytes_in:>100000",
          timeRange: "5m",
          groupBy: "sourceIp",
          topN: 20,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block Top Attack Sources",
        description: "Apply firewall block rules for the identified top attack IPs",
        actionType: "block_ip",
        actionConfig: {
          ipList: "{{steps[1].topSources}}",
          duration: 3600,
          scope: "perimeter_firewall",
          comment: "DDoS mitigation - auto-blocked",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Enable Rate Limiting",
        description: "Apply aggressive rate limiting on affected endpoints or protocols",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/security/rate-limit",
          method: "POST",
          body: { mode: "aggressive", targetPort: "{{triggerData.targetPort}}", rateLimit: "100rps" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify NOC and Security Team",
        description: "Alert NOC and security team about ongoing DDoS attack",
        actionType: "send_notification",
        actionConfig: {
          channel: "soc_email",
          urgency: "critical",
          subject: "DDoS Attack in Progress - {{triggerData.targetIp}}",
          includeMetrics: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create DDoS Incident Ticket",
        description: "Open a P1 incident ticket for DDoS tracking and SLA management",
        actionType: "create_ticket",
        actionConfig: {
          priority: "P1",
          category: "availability",
          title: "DDoS Attack - {{triggerData.targetIp}}",
          assignTeam: "network_security",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 14. Zero-Day Vulnerability Response ──────────────────────────────────
  {
    name: "Zero-Day Vulnerability Response",
    description: "Rapid response playbook for zero-day exploit attempts: immediate containment, threat hunting, and patch tracking",
    category: "incident_response",
    triggerType: "manual",
    triggerConditions: { alertCategories: ["exploitation", "intrusion"] },
    priority: 1,
    requiresApproval: true,
    estimatedDuration: 600,
    tags: ["zero-day", "cve", "exploitation", "critical"],
    steps: [
      {
        name: "Identify Affected Systems",
        description: "Query asset inventory for systems running the vulnerable software version",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/network-assets",
          method: "GET",
          params: { os: "{{triggerData.affectedSoftware}}", includeVulnScan: true },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Hunt for Exploitation Indicators",
        description: "Search logs for known indicators of the zero-day exploit pattern",
        actionType: "query_logs",
        actionConfig: {
          query: "{{triggerData.exploitPattern}} OR cve:{{triggerData.cveId}}",
          timeRange: "72h",
          includeNetflow: true,
          limit: 500,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Isolate Confirmed Compromised Hosts",
        description: "Network-isolate any hosts where exploitation was confirmed",
        actionType: "isolate_host",
        actionConfig: {
          hosts: "{{steps[1].affectedHosts}}",
          keepManagementAccess: true,
          notifyOwner: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Apply Emergency Mitigations",
        description: "Deploy available WAF rules, IPS signatures, or compensating controls",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/security/signatures/deploy",
          method: "POST",
          body: { cveId: "{{triggerData.cveId}}", ruleSet: "emergency" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify Executive and Legal",
        description: "Escalate zero-day to CISO, executive team, and legal counsel",
        actionType: "send_notification",
        actionConfig: {
          channel: "executive_email",
          urgency: "critical",
          subject: "Zero-Day Alert: {{triggerData.cveId}} - Active Exploitation Detected",
          requiresReadReceipt: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Track Patch Availability",
        description: "Monitor vendor advisory for patch release and schedule emergency change",
        actionType: "create_ticket",
        actionConfig: {
          priority: "P1",
          category: "vulnerability",
          title: "Emergency Patch - {{triggerData.cveId}}",
          assignTeam: "vulnerability_management",
          dueInHours: 24,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 15. Supply Chain Incident Response ───────────────────────────────────
  {
    name: "Supply Chain Incident Response",
    description: "Response to suspected software supply chain compromise: affected package identification, dependency scanning, and vendor notification",
    category: "incident_response",
    triggerType: "manual",
    triggerConditions: {},
    priority: 1,
    requiresApproval: true,
    estimatedDuration: 900,
    tags: ["supply-chain", "solarwinds", "sbom", "third-party"],
    steps: [
      {
        name: "Identify Affected Package / Software",
        description: "Determine which package or software version is compromised and its SHA256 hash",
        actionType: "query_logs",
        actionConfig: {
          query: "process:{{triggerData.affectedPackage}} OR file_hash:{{triggerData.maliciousHash}}",
          timeRange: "30d",
          limit: 1000,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Scan All Systems for Package Presence",
        description: "Identify all hosts that have the compromised package installed",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/network-assets/software-scan",
          method: "POST",
          body: { packageName: "{{triggerData.affectedPackage}}", version: "{{triggerData.affectedVersion}}" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Check for Backdoor Indicators",
        description: "Hunt for C2 communications or backdoor activity from affected hosts",
        actionType: "query_logs",
        actionConfig: {
          query: "sourceHost:{{steps[1].affectedHosts}} AND (outbound_connection OR dns_query OR authentication)",
          timeRange: "90d",
          anomalyDetection: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Isolate High-Risk Hosts",
        description: "Isolate hosts where backdoor communication was detected",
        actionType: "isolate_host",
        actionConfig: {
          hosts: "{{steps[2].compromisedHosts}}",
          keepManagementAccess: true,
          escalateToCIRTeam: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify Vendor and Regulatory Bodies",
        description: "Contact affected vendor and report to CISA/relevant regulators if required",
        actionType: "send_notification",
        actionConfig: {
          channel: "compliance_email",
          subject: "Supply Chain Compromise Notice - {{triggerData.affectedPackage}}",
          recipients: ["ciso", "legal", "compliance"],
          includeIocs: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create P1 Incident and Forensics Request",
        description: "Open incident ticket and request forensic investigation of affected systems",
        actionType: "create_ticket",
        actionConfig: {
          priority: "P1",
          category: "supply_chain",
          title: "Supply Chain Compromise - {{triggerData.affectedPackage}}",
          assignTeam: "incident_response",
          forensicsRequired: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 16. DNS Hijacking / Cache Poisoning Response ──────────────────────────
  {
    name: "DNS Hijacking Response",
    description: "Detect and respond to DNS cache poisoning or domain hijacking: verify resolution, block malicious resolvers, restore legitimate records",
    category: "threat_containment",
    triggerType: "alert_based",
    triggerConditions: { alertCategories: ["dns", "network"] },
    priority: 2,
    requiresApproval: false,
    estimatedDuration: 300,
    tags: ["dns", "hijacking", "cache-poisoning"],
    steps: [
      {
        name: "Verify Suspicious DNS Resolution",
        description: "Compare current DNS responses to known-good baselines for affected domains",
        actionType: "query_logs",
        actionConfig: {
          query: "dns_query AND (nxdomain OR new_ip_for_known_domain)",
          timeRange: "1h",
          groupBy: "domain",
          limit: 50,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Identify Affected DNS Resolvers",
        description: "Find DNS servers returning poisoned responses",
        actionType: "query_logs",
        actionConfig: {
          query: "dns_response AND answer_ip:{{triggerData.suspiciousIp}}",
          timeRange: "24h",
          groupBy: "dnsServer",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block Malicious Resolver IPs",
        description: "Block known-malicious DNS resolver IPs at the network perimeter",
        actionType: "block_ip",
        actionConfig: {
          ipList: "{{triggerData.maliciousDnsServers}}",
          protocol: "UDP/53",
          duration: 86400,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Flush DNS Cache on Affected Resolvers",
        description: "Clear DNS cache on internal resolvers to eliminate poisoned entries",
        actionType: "run_script",
        actionConfig: {
          script: "clear-dns-cache",
          targets: "{{steps[1].affectedResolvers}}",
          timeout: 120,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify Network Team",
        description: "Alert network team to verify DNS infrastructure integrity",
        actionType: "send_notification",
        actionConfig: {
          channel: "network_team",
          urgency: "high",
          subject: "DNS Hijacking Detected - Immediate Review Required",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 17. API Security Incident Response ───────────────────────────────────
  {
    name: "API Security Incident Response",
    description: "Response to API abuse including credential stuffing via API, token theft, or API scraping attacks",
    category: "incident_response",
    triggerType: "alert_based",
    triggerConditions: { alertCategories: ["api_abuse", "web_attack"] },
    priority: 2,
    requiresApproval: false,
    estimatedDuration: 240,
    tags: ["api", "token-theft", "credential-stuffing", "rate-limiting"],
    steps: [
      {
        name: "Identify Abusive API Client",
        description: "Find API keys, tokens, or client IPs generating anomalous request volume",
        actionType: "query_logs",
        actionConfig: {
          query: "http_status:401 OR http_status:403 OR api_error:rate_exceeded",
          timeRange: "1h",
          groupBy: ["sourceIp", "apiKey", "userId"],
          limit: 100,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Revoke Compromised API Keys",
        description: "Immediately revoke API keys identified as compromised or abused",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/api-keys/{{triggerData.compromisedKeyId}}/revoke",
          method: "POST",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Apply Enhanced Rate Limiting",
        description: "Set aggressive rate limits on affected endpoints for abusive clients",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/security/rate-limit",
          method: "POST",
          body: { clientIp: "{{steps[0].topAbusiveIps}}", limit: "10rpm", duration: 3600 },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block Abusive Source IPs",
        description: "Block top offending IP addresses at WAF/firewall level",
        actionType: "block_ip",
        actionConfig: {
          ipList: "{{steps[0].topAbusiveIps}}",
          duration: 86400,
          scope: "waf",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify API Owner and Affected Users",
        description: "Inform API owners and any users whose data may have been accessed",
        actionType: "send_notification",
        actionConfig: {
          channel: "security_email",
          subject: "API Security Incident - {{triggerData.affectedEndpoint}}",
          includeAffectedUsers: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create API Security Incident Ticket",
        description: "Open ticket for tracking and post-incident review",
        actionType: "create_ticket",
        actionConfig: {
          priority: "P2",
          category: "api_security",
          title: "API Abuse Incident - {{triggerData.affectedEndpoint}}",
          assignTeam: "application_security",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 18. Container / Kubernetes Security Incident ──────────────────────────
  {
    name: "Container Security Incident Response",
    description: "Response to container escape, privileged pod exploitation, or Kubernetes API server compromise",
    category: "incident_response",
    triggerType: "alert_based",
    triggerConditions: { alertCategories: ["container", "cloud"] },
    priority: 1,
    requiresApproval: true,
    estimatedDuration: 480,
    tags: ["kubernetes", "container", "docker", "escape", "pod-security"],
    steps: [
      {
        name: "Identify Affected Container / Pod",
        description: "Determine which container, pod, or namespace is involved",
        actionType: "query_logs",
        actionConfig: {
          query: "container_escape OR privileged_container OR kubernetes_api_abuse",
          timeRange: "30m",
          groupBy: ["podName", "namespace", "nodeIp"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Capture Container State",
        description: "Take a snapshot of running container process list, network connections, and filesystem changes",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/forensics/container-snapshot",
          method: "POST",
          body: { podId: "{{triggerData.podId}}", namespace: "{{triggerData.namespace}}" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Terminate Compromised Pod",
        description: "Forcefully delete the compromised pod to stop active exploitation",
        actionType: "run_script",
        actionConfig: {
          script: "kubectl-delete-pod",
          args: { pod: "{{triggerData.podId}}", namespace: "{{triggerData.namespace}}", force: true },
          timeout: 60,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Apply Network Policy Restriction",
        description: "Apply restrictive Kubernetes NetworkPolicy to isolate the affected namespace",
        actionType: "run_script",
        actionConfig: {
          script: "apply-network-policy",
          args: { namespace: "{{triggerData.namespace}}", policy: "deny-all" },
          timeout: 120,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Rotate Kubernetes Service Account Tokens",
        description: "Invalidate and rotate service account tokens for the affected namespace",
        actionType: "run_script",
        actionConfig: {
          script: "rotate-service-account-tokens",
          args: { namespace: "{{triggerData.namespace}}" },
          timeout: 180,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify DevSecOps Team",
        description: "Alert the DevSecOps and platform engineering teams for investigation",
        actionType: "send_notification",
        actionConfig: {
          channel: "devsecops_slack",
          urgency: "critical",
          subject: "Container Security Incident - Pod {{triggerData.podId}}",
          includeForensics: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 19. Third-Party / Vendor Incident ─────────────────────────────────────
  {
    name: "Third-Party Vendor Incident Response",
    description: "Response to security incidents originating from or affecting third-party vendor integrations or contractor access",
    category: "incident_response",
    triggerType: "manual",
    triggerConditions: {},
    priority: 2,
    requiresApproval: true,
    estimatedDuration: 360,
    tags: ["vendor", "third-party", "contractor", "supply-chain"],
    steps: [
      {
        name: "Identify Affected Vendor Accounts",
        description: "Find all active sessions and actions taken by vendor/contractor accounts",
        actionType: "query_logs",
        actionConfig: {
          query: "userId:{{triggerData.vendorUserId}} OR sourceIp:{{triggerData.vendorIpRange}}",
          timeRange: "7d",
          limit: 500,
          includeAuthEvents: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Revoke Vendor Access Tokens",
        description: "Immediately revoke all active sessions and API tokens for vendor accounts",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/security/sessions/revoke-by-user",
          method: "POST",
          body: { userId: "{{triggerData.vendorUserId}}", reason: "Security incident investigation" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Disable Vendor VPN / SSO Access",
        description: "Disable VPN certificates and SSO entitlements for affected vendor",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/identity/disable-external-access",
          method: "POST",
          body: { vendorId: "{{triggerData.vendorId}}" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Audit All Vendor-Accessible Resources",
        description: "List all systems and data stores the vendor could access",
        actionType: "query_logs",
        actionConfig: {
          query: "userId:{{triggerData.vendorUserId}} AND (file_access OR database_query OR api_call)",
          timeRange: "30d",
          groupBy: "resource",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify Vendor Security Contact",
        description: "Formally notify the vendor's security team about the incident",
        actionType: "send_notification",
        actionConfig: {
          channel: "external_email",
          recipients: ["{{triggerData.vendorSecurityEmail}}"],
          subject: "Security Incident Notification - Vendor Account Suspension",
          formal: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Create Vendor Incident Ticket",
        description: "Open vendor incident tracking ticket with full audit trail",
        actionType: "create_ticket",
        actionConfig: {
          priority: "P2",
          category: "third_party",
          title: "Vendor Security Incident - {{triggerData.vendorName}}",
          assignTeam: "legal_and_compliance",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },

  // ── 20. Social Engineering / Business Email Compromise ────────────────────
  {
    name: "Business Email Compromise Response",
    description: "Response to suspected BEC, spear phishing, or social engineering targeting executives",
    category: "incident_response",
    triggerType: "manual",
    triggerConditions: {},
    priority: 2,
    requiresApproval: true,
    estimatedDuration: 300,
    tags: ["bec", "social-engineering", "phishing", "wire-fraud"],
    steps: [
      {
        name: "Analyze Suspicious Email Headers",
        description: "Check SPF/DKIM/DMARC alignment, sender reputation, and display name spoofing",
        actionType: "query_logs",
        actionConfig: {
          query: "email_from:{{triggerData.suspiciousSender}} OR email_subject:{{triggerData.subject}}",
          timeRange: "72h",
          includeHeaders: true,
          limit: 100,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Find All Recipients of Malicious Email",
        description: "Identify everyone who received the BEC/phishing email",
        actionType: "query_logs",
        actionConfig: {
          query: "email_message_id:{{triggerData.messageId}}",
          timeRange: "48h",
          groupBy: "recipient",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Recall / Quarantine the Email",
        description: "Recall the email from all recipient mailboxes if possible",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/email/quarantine",
          method: "POST",
          body: { messageId: "{{triggerData.messageId}}", recipients: "{{steps[1].recipients}}" },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Check for Wire Transfers or Credential Compromise",
        description: "Verify no fraudulent financial transactions or credential compromise occurred",
        actionType: "query_logs",
        actionConfig: {
          query: "userId:{{steps[1].recipients}} AND (wire_transfer OR password_change OR account_change)",
          timeRange: "24h",
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Force Password Reset for Affected Users",
        description: "Force password reset and session invalidation for any users who interacted with the email",
        actionType: "run_script",
        actionConfig: {
          script: "force-password-reset",
          targets: "{{steps[3].affectedUsers}}",
          invalidateSessions: true,
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Block Sender Domain / IP",
        description: "Add sender domain and IP to email blocklist",
        actionType: "api_call",
        actionConfig: {
          endpoint: "/api/email/blocklist",
          method: "POST",
          body: {
            domain: "{{triggerData.senderDomain}}",
            ip: "{{triggerData.senderIp}}",
            reason: "BEC/Phishing",
          },
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
      {
        name: "Notify Finance and HR",
        description: "Alert finance team to verify no unauthorized transactions; notify HR for awareness",
        actionType: "send_notification",
        actionConfig: {
          channel: "finance_email",
          urgency: "critical",
          subject: "BEC Alert - Verify Recent Wire Transfer Requests",
          recipients: ["finance", "hr", "executive_assistants"],
        },
        onSuccess: "continue",
        onFailure: "continue",
      },
    ],
  },
];

// ── Seed function ─────────────────────────────────────────────────────────────

export async function seedOutOfBoxPlaybooks(): Promise<{ seeded: number; skipped: number }> {
  let seeded = 0;
  let skipped = 0;

  try {
    await db.execute(sql.raw(`SELECT pg_advisory_lock(15204670)`));

    try {
      const allTenants = await db.select({ id: tenants.id }).from(tenants).limit(5000);

      if (allTenants.length === 0) {
        pbLog.info("[Seed] No tenants found — playbooks will be seeded when first tenant is created");
        return { seeded: 0, skipped: 0 };
      }

      for (const tenant of allTenants) {
        const existing = await db.select().from(soarPlaybooks)
          .where(eq(soarPlaybooks.tenantId, tenant.id));

        if (existing.length > 0) {
          skipped += OUT_OF_BOX_PLAYBOOKS.length;
          continue;
        }

        for (const pb of OUT_OF_BOX_PLAYBOOKS) {
          const { steps, ...playbookData } = pb;

          const [playbook] = await db.insert(soarPlaybooks).values({
            ...playbookData,
            tenantId: tenant.id,
            isTemplate: true,
          }).returning();

          for (let i = 0; i < steps.length; i++) {
            await db.insert(soarPlaybookSteps).values({
              playbookId: playbook.id,
              stepOrder: i + 1,
              name: steps[i].name,
              description: steps[i].description,
              actionType: steps[i].actionType,
              actionConfig: steps[i].actionConfig,
              onSuccess: steps[i].onSuccess || "continue",
              onFailure: steps[i].onFailure || "stop",
              timeoutSeconds: steps[i].timeoutSeconds || 300,
              isParallel: steps[i].isParallel || false,
            });
          }

          seeded++;
        }

        pbLog.info(`[Seed] Seeded ${OUT_OF_BOX_PLAYBOOKS.length} SOAR playbooks for tenant ${tenant.id}`);
      }
    } finally {
      await db.execute(sql.raw(`SELECT pg_advisory_unlock(15204670)`));
    }
  } catch (err: any) {
    pbLog.error("[Seed] Failed to seed playbooks:", { error: err?.message });
  }

  return { seeded, skipped };
}

export { OUT_OF_BOX_PLAYBOOKS };
