/**
 * ExSIEM Out-of-Box Rules & Log Parsers v0.1.0
 *
 * Seeds the database with production-ready correlation rules on first startup.
 * Also provides log normalization for common formats.
 *
 * Rules are based on real-world MITRE ATT&CK techniques and cover:
 *   - Brute force detection (multiple thresholds)
 *   - Privilege escalation indicators
 *   - Lateral movement detection
 *   - Malware/ransomware indicators
 *   - Data exfiltration patterns
 *   - Defense evasion (log clearing, AV disable)
 *   - C2 beaconing heuristics
 *   - Credential dumping indicators
 *
 * #StumpIndustriesLLC;)
 */

import { correlationRules, tenants } from "@shared/schema";
import { eq, sql, inArray } from "drizzle-orm";
import type { SeedRule } from "./rules/types";
import { RULES_PACK01 } from "./rules/pack01-gaps-found-by-sweeping-the-library-for-security";
import { RULES_PACK02 } from "./rules/pack02-cloud-security-rules";
import { RULES_PACK03 } from "./rules/pack03-powershell-advanced-attacks";
import { RULES_PACK04 } from "./rules/pack04-security-tools-abuse";
import { RULES_PACK05 } from "./rules/pack05-saas-cloud-application-security";
import { RULES_PACK06 } from "./rules/pack06-supply-chain-third-party-risk";
import { RULES_PACK07 } from "./rules/pack07-mobile-security-advanced";
import { RULES_PACK08 } from "./rules/pack08-data-discovery-classification";
import { RULES_PACK09 } from "./rules/pack09-final-batch-miscellaneous-advanced-detection";
import { RULES_PACK10 } from "./rules/pack10-industry-vertical-manufacturing";
import { RULES_PACK11 } from "./rules/pack11-cryptocurrency-blockchain-security";
import { RULES_PACK12 } from "./rules/pack12-insider-threat-advanced";
import { RULES_PACK13 } from "./rules/pack13-kubernetes-container-advanced";
import { RULES_PACK14 } from "./rules/pack14-batch-88-vpn-and-remote-access-threats";
import { RULES_PACK15 } from "./rules/pack15-agentic-attack-frameworks";
import { probe, takeCapped } from "./sweepCoverage";

// Same knob as the retention and tiering sweeps: one number an MSSP raises once.
// Resolved per call, not at module load — see storageTieringEngine.tenantSweepCap.
function tenantSeedCap(): number {
  return Math.max(100, parseInt(process.env.RETENTION_TENANT_CAP ?? "5000", 10) || 5000);
}

// ── Out-of-Box Correlation Rules ─────────────────────────────────────────────

// SeedRule moved verbatim to server/rules/types.ts so the rule packs can
// share it; re-exported here so the type stays nameable from this module.
export type { SeedRule } from "./rules/types";

// MECHANICALLY SPLIT: the ~1,700 rule definitions now live in
// server/rules/packNN-*.ts, moved byte-verbatim from this file. The
// concatenation order below IS the original array order and is load-bearing:
// resolveRuleLibrary groups duplicate names by first-seen order, and seeding
// order must not change. Add new rules to the LAST pack (or a new pack
// appended at the end) to preserve first-seen semantics for existing names.
const OUT_OF_BOX_RULES: SeedRule[] = [
  ...RULES_PACK01,
  ...RULES_PACK02,
  ...RULES_PACK03,
  ...RULES_PACK04,
  ...RULES_PACK05,
  ...RULES_PACK06,
  ...RULES_PACK07,
  ...RULES_PACK08,
  ...RULES_PACK09,
  ...RULES_PACK10,
  ...RULES_PACK11,
  ...RULES_PACK12,
  ...RULES_PACK13,
  ...RULES_PACK14,
  ...RULES_PACK15,
];


// ── Duplicate-name resolution ────────────────────────────────────────────────
//
// The library accreted over time and grew rules that share a `name` — 70 names,
// 83 excess copies. The seeder keyed uniqueness on name, so for every collision
// it seeded the FIRST definition and silently discarded the rest. That was not a
// harmless double-entry: an audit found ALL of the collisions are DIVERGENT —
// different regex, threshold, or rule type — so each dropped copy was a distinct
// detection strategy that never protected anyone (e.g. the count-based "Port Scan
// Detected" shadowed the IDS-verdict one; a critical "Windows Event Log Cleared"
// was masked by a high one).
//
// resolveRuleLibrary() recovers that lost coverage WITHOUT a 40k-line hand-edit,
// and — more importantly — fixes it for every FUTURE collision too:
//
//   · MERGE when the copies are the same shape (all single-condition, same field,
//     operator=regex, same ruleType and ruleLogic): they are the same strategy
//     with hand-split pattern lists, so union the regexes into one rule and keep
//     the HIGHEST severity. One rule, no new alert, full pattern coverage.
//
//   · RENAME when the copies differ structurally (different ruleType/threshold, or
//     multi-condition): they are genuinely different detections, so all of them
//     must survive. The first keeps the bare name; each other is disambiguated —
//     by its ruleType when that is what differs, else by an index — so it seeds as
//     its own rule instead of being thrown away.
//
// The output has unique names by construction, so the seeder's downstream de-dup
// becomes a no-op and every strategy reaches the customer.

const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

function unionRegexValues(values: string[]): string {
  // Combine `(?i)A`, `(?i)B` → `(?i)(?:A)|(?:B)`. Strip each copy's own leading
  // (?i) (we re-add one), wrap each in a non-capturing group so a top-level `|`
  // inside a copy keeps its scope, and drop exact-duplicate branches.
  const seen = new Set<string>();
  const branches: string[] = [];
  for (const v of values) {
    const body = v.replace(/^\(\?i\)/, "");
    if (seen.has(body)) continue;
    seen.add(body);
    branches.push(`(?:${body})`);
  }
  return `(?i)${branches.join("|")}`;
}

// ── Retired / renamed built-in rules ────────────────────────────────────────
// The out-of-box seeder identifies a rule by its NAME: that is how it decides
// what a tenant is missing, and how the upgrade refresh finds the row to bring
// up to current logic. So renaming a built-in rule in source silently ORPHANS
// the old row — the refresh can no longer match it, the insert step sees the new
// name as missing, and every existing install ends up running BOTH: the old,
// broken definition forever, plus the repaired one beside it. Retiring a rule
// outright is the same story without the second half.
//
// A rename cannot be inferred (two rules differing in name and conditions are
// indistinguishable from one rule that changed), so it is declared here.
//
//   "old name": "new name"   → rename in place, preserving the row id so alerts
//                              already linked to it keep resolving
//   "old name": null         → the rule is withdrawn; delete the row
//
// Customer-tuned rows are never touched (same untouched-since-creation rule the
// refresh uses), so a rule someone has edited keeps its own name and logic.
export const RETIRED_RULE_NAMES: Record<string, string | null> = {
  // ── 2026-11-14: 204 WITHDRAWALS, approved by the project owner from a sorted list ──
  // 195 RULES WHOSE PATTERN WAS A SENTENCE. Each matched text such as
  // `unauthori[sz]ed.*access.*detected` — words no log source writes. Such a rule
  // can fire only if another product has already detected the thing and described
  // it in those words; none had ever been fired by a real log line (UNTESTED in
  // the rule ledger, by exhaustive probing with real vendor records), and each
  // one counted toward the headline rule total. Where the technique is real and
  // observable the rule was rebuilt on its real event instead (twelve were, the
  // same week) — these are the ones for which no such event exists in a log.
  "5G Network Slicing Security Violation": null,
  "API Rate Limit Bypass Attempt": null,
  "ASLR Bypass via Information Leak": null,
  "AWS S3 Glacier Vault Restoration Anomaly": null,
  "Abnormal Login Time for User": null,
  "Abnormal Working Hours Pattern": null,
  "Access Certification Violation - Uncertified Access": null,
  "Access to Server Room by Unauthorized Personnel": null,
  "Account Dormancy Violation - Long Inactive Account Active": null,
  "Actuarial Data Unauthorized Access": null,
  "Agricultural IoT Sensor Tampering": null,
  "Alert Fatigue Detection - Analyst Workload Spike": null,
  "Android Accessibility Service Abuse": null,
  "Android Sideloading Malware Detected": null,
  "Application Fingerprinting via HTTP Headers": null,
  "Application Layer DDoS - HTTP Flood": null,
  "Attacker Infrastructure Hosting on Cloud Provider": null,
  "Badge Access to Restricted Area Outside Hours": null,
  "Badge/Physical Access Anomaly": null,
  "Binary Padding / File Inflation": null,
  "Binary Padding Anti-Analysis": null,
  "Binary Padding for Hash Evasion": null,
  "Bluetooth Device Pairing on Corporate Asset": null,
  "Bot Activity Detected": null,
  "Broken Function Level Authorization in API": null,
  "Building Management System Unauthorized Access": null,
  "Business Logic Abuse - Mass Account Creation": null,
  "C2 via QUIC Protocol": null,
  "CIS Benchmark Compliance Drift": null,
  "CORS Misconfiguration Exploitation": null,
  "CSRF Token Predictability Exploitation": null,
  "Callback Phishing (Voice Phishing / Vishing)": null,
  "Card Present Fraud - CNP Velocity": null,
  "Certificate Transparency Log Mining": null,
  "Clipboard Hijacking for Cryptocurrency Address Swap": null,
  "Cloud Billing Anomaly - Unexpected Cost Spike": null,
  "Cloud Function Invoked with Unexpected Parameters": null,
  "Cloud Infrastructure Discovery": null,
  "Cloud Infrastructure Discovery via AWS/Azure/GCP APIs": null,
  "Cloud Resource Deployed in Unauthorized Region": null,
  "Compromised Website Used as Watering Hole": null,
  "Conference Bridge Hijacking Attempt": null,
  "Connected Vehicle OBD-II Port Unauthorized Access": null,
  "Contractor Account Accessing Sensitive Systems": null,
  "Corporate LinkedIn OSINT Harvesting": null,
  "Cross-Site Request Forgery (CSRF) Attack": null,
  "DNS Amplification DDoS Attack": null,
  "DNS Sinkholing Evasion Detected": null,
  "Data Exfiltration via Pastebin/Code Sharing Sites": null,
  "Defense Industrial Base Spearphishing Campaign": null,
  "Edge Node Compromise Indicator": null,
  "Employee Accessing Competitor Intelligence": null,
  "Employee Email Address Harvesting": null,
  "Endpoint Memory Forensic Evasion": null,
  "Exam System Integrity Attack": null,
  "Excessive After-Hours Financial Transactions": null,
  "Excessive Failed Role Certification": null,
  "Exfiltration via Encrypted Messaging Apps": null,
  "Exfiltration via Physical Medium - Printer": null,
  "Extended Reality (XR) Sensor Data Exfiltration": null,
  "Fallback Channel - Secondary C2 Activated": null,
  "False Positive Tuning Alert Storm": null,
  "Federated Learning Gradient Poisoning": null,
  "Fleet Telematics System Unauthorized Access": null,
  "GCP Cloud Run Serverless Container Abuse": null,
  "GCP Cloud Shell Persistent Backdoor": null,
  "GRE Tunnel Covert Channel": null,
  "Geofence Violation - Access from Prohibited Country": null,
  "Go Binary Reverse Shell": null,
  "HL7 / FHIR API Unauthorized Access": null,
  "HTTP Proxy Chain Detected": null,
  "Helm Chart Deploy from Untrusted Registry": null,
  "High CPU Usage by Unknown Process": null,
  "Homoglyph / Unicode Domain Phishing": null,
  "ICMP Tunneling Data Exfiltration": null,
  "IIS Short File Name Enumeration": null,
  "Inbound Connection to Internal Service from Internet": null,
  "Indicator Blocking via Null Route": null,
  "Indicator of Compromise Masking": null,
  "Insurance Claims System Fraud": null,
  "Inter-Process Communication Abuse": null,
  "Inventory System Manipulation for Fraud": null,
  "Job Posting Intelligence Gathering": null,
  "LinkedIn OSINT Employee Enumeration": null,
  "Linux Auditd - Outbound Network Connection from Unexpected Process": null,
  "Linux Auditd - Setuid/Setgid Binary Executed": null,
  "Log Source Silence - Critical Asset": null,
  "Logistics Supply Chain Tracking Manipulation": null,
  "Long-Running Suspicious Process": null,
  "Low and Slow Network Scan": null,
  "Lua Script Malicious Execution": null,
  "MAC Address Spoofing Detected": null,
  "MDM Policy Bypass Detected": null,
  "MPLS Label Spoofing Attack": null,
  "MQTT Broker Unauthorized Topic Subscription": null,
  "Malicious DNS CNAME Redirect Chain": null,
  "Manufacturing ERP Production Data Tampering": null,
  "Mass Print Job Submission": null,
  "Mean Time to Detect Threshold Exceeded": null,
  "Memory Forensics Countermeasures": null,
  "Micro-segmentation Policy Violation": null,
  "Misconfigured CORS Policy Exploitation": null,
  "Mobile Device Management Bypass Detected": null,
  "Money Laundering via Structured Transactions": null,
  "Multiple Failed Incident Escalations": null,
  "NFT Smart Contract Phishing": null,
  "NIS2 Directive Security Incident Report Required": null,
  "NTP Amplification DDoS Attack": null,
  "Network Beaconing Pattern Detection": null,
  "Network Topology Discovery via SNMP Walk": null,
  "Network Traffic Spike to Single Destination": null,
  "Orphaned Account - No Owner for 90 Days": null,
  "Orphaned Account With Active Sessions": null,
  "PCI DSS - Cardholder Data Access Outside Business Hours": null,
  "Passive DNS Historical Record Harvesting": null,
  "Passive DNS Similarity to Known Bad Domain": null,
  "Password Policy Violation - Password Reuse": null,
  "Patch Management Overdue Critical Vulnerability": null,
  "Peer Group Outlier - Unusual Application Access": null,
  "Port Knocking Sequence Detected": null,
  "Port/Maritime Logistics System Compromise": null,
  "Pretexting Call to Help Desk Detected": null,
  "Privileged Access Workstation Policy Bypass": null,
  "Privileged Account Created Outside ITSM Process": null,
  "Privileged Account Without MFA": null,
  "Privileged Role Assigned Outside IAM Workflow": null,
  "Privileged User Accessing HR Systems for Targeting": null,
  "Protocol Tunneling via HTTP/2": null,
  "Quality Control System Data Manipulation": null,
  "Quantum-Safe Migration Policy Violation": null,
  "RPA Bot Unauthorized Process Execution": null,
  "Recycle Bin Used to Stage Files Before Deletion": null,
  "Role Mining Anomaly - Excessive Permission Accumulation": null,
  "SAST Finding - Critical Code Vulnerability": null,
  "SIEM Query Evasion Pattern": null,
  "SIEM Query Performance Degradation": null,
  "SLA Breach - P1 Incident Unacknowledged": null,
  "SMS Smishing Attack Detected": null,
  "SSL Certificate Transparency Log Monitoring": null,
  "SSL/TLS Certificate About to Expire on Critical Service": null,
  "SSL/TLS Certificate Expired in Production": null,
  "STIX/TAXII Indicator Match - Domain": null,
  "STIX/TAXII Indicator Match - IP": null,
  "Salesforce Bulk API Data Export": null,
  "Salesforce Profile Permission Escalation": null,
  "Scheduled Transfer - Timed Data Exfiltration": null,
  "Security Control Failure - Compensating Control Required": null,
  "Sensitive Data Discovered in Non-Approved Location": null,
  "Sensitive Document Printed by Unauthorized User": null,
  "ServiceNow / JIRA Sensitive Ticket Viewed by Unauthorized User": null,
  "ServiceNow Workflow Script Injection": null,
  "Shadow IT - Unapproved SaaS Application Usage": null,
  "Shodan/Censys Infrastructure Scanning": null,
  "Shodan/Censys Search for Organization Assets": null,
  "Smart Lock Physical Access Bypass": null,
  "Software Bill of Materials Violation": null,
  "Splunk SIEM Correlation Rule Alert": null,
  "Stale Account Sudden Activity": null,
  "Subdomain Takeover for Email Spoofing": null,
  "Subnet Pivot Scan from Compromised Host": null,
  "Sudo Token Reuse After Expiry": null,
  "Suspicious Cryptocurrency Transaction Pattern": null,
  "Syslog Source IP Mismatch": null,
  "T1074.002 Remote Data Staging": null,
  "T1119 Automated Collection via Scripts": null,
  "TA453 Charming Kitten Spearphishing": null,
  "TCP/IP Covert Channel via Flag Manipulation": null,
  "TLS Certificate Transparency Log Anomaly": null,
  "Terraform Cloud API Token Used from Unexpected Location": null,
  "Third-Party Software Vulnerability in Production": null,
  "Threat Actor Reconnaissance via Job Postings": null,
  "Threat Intelligence Feed Health Check Failure": null,
  "Traffic Signaling via Wake-on-LAN Packets": null,
  "USB Storage Device Connected to Classified System": null,
  "Unauthorized Discount or Price Override": null,
  "Unpatched System Connecting to Sensitive Network": null,
  "Unquoted Service Path Exploitation": null,
  "User Accessing Unusual Systems": null,
  "User Baseline Deviation - New Application Access": null,
  "User Behavior Velocity Anomaly": null,
  "User First-Time Access to Sensitive Share": null,
  "Video Capture via Camera": null,
  "Virtualization/Sandbox Detection by Malware": null,
  "Vulnerability Scanner Running from Production Host": null,
  "WHOIS Data Mining for Target Organization": null,
  "Watering Hole Attack Indicator": null,
  "Wayback Machine / Web Archive Reconnaissance": null,
  "Webhook Configuration Abused for Data Exfiltration": null,
  "Workday HR Data Mass Export": null,
  "ZIP Bomb / Decompression Bomb Detected": null,
  "ZTNA Micro-Segment Bypass Attempt": null,
  "Zero Trust - Device Posture Check Failed": null,
  "Zero Trust - Micro-Segmentation Boundary Violation": null,
  "Zoom Recording Downloaded": null,
  "gRPC Service Enumeration": null,
  // NINE DUPLICATES: another rule already fires on the same observable (probed
  // with a real record: the other rule fired, this one stayed silent).
  "AgentTesla Keylogger Data Exfiltration": null,
  "DOM-Based XSS Attack": null,
  "Large ICMP Payload Covert Channel": null,
  "Lateral Movement via MSSQL Linked Servers": null,
  "Long-Term Dormant Account Sudden Activity": null,
  "Security Certificate Transparency Abuse": null,
  "Unmanaged Device Accessing Corporate Resources": null,
  "Unsigned Binary Executed from Temp Directory": null,
  "Wi-Fi Deauthentication Attack": null,

  // ── 2.1402.0 ─────────────────────────────────────────────────────────────
  // FOUR WITHDRAWALS FROM THE CREDENTIAL ACCESS CLUSTER. Each was probed against a
  // real vendor record alongside the whole library, and in each case ANOTHER rule
  // already fired on that record while this one stayed silent. Two rules on one
  // observable is not twice the coverage; it is one finding and one duplicate
  // alert, and the duplicate is the rule nobody has ever seen fire.
  //
  // "AWS Secrets Manager Mass Retrieval" and "Cloud Secrets Manager Bulk
  // Retrieval" are the same rule twice — both threshold 10 grouped by user. The
  // cloud-wide one fires on a real BatchGetSecretValue and covers Azure Key Vault
  // and GCP Secret Manager too; the AWS-only one matched neither a single
  // GetSecretValue nor a batch of 87, because it wanted `GetSecretValue.*bulk`.
  //
  // "Malicious DHCP Server on Network" wanted `rogue.*DHCP.*server.*detected`.
  // "Rogue DHCP Server" reads what Cisco actually writes — DHCP snooping denying
  // an offer from an untrusted port — and fired on the real record.
  //
  // "Secret Scanning Alert - Hardcoded Credentials" wanted
  // `secret.*scan.*hardcoded.*credential`. "Secret Committed to a Source
  // Repository" is critical, reads `secret_scanning_alert` and the token shapes
  // themselves, and fired on the real GitHub webhook.
  //
  // "WPA3/WPA2 PMKID Attack Attempt" is merged INTO "WPA2/WPA3 Handshake
  // Capture", which now reads both the EAPOL capture and the PMKID retrieval.
  // The two rules had crossed: the PMKID record fired the handshake rule and the
  // PMKID rule missed it. Withdrawn rather than renamed, because the surviving
  // rule already has its own row and a rename would collide with it.
  "AWS Secrets Manager Mass Retrieval": null,
  "Malicious DHCP Server on Network": null,
  "Secret Scanning Alert - Hardcoded Credentials": null,
  "WPA3/WPA2 PMKID Attack Attempt": null,
  // ── 2.1397.0 ─────────────────────────────────────────────────────────────
  // TWO WITHDRAWALS FROM THE CRITICAL UNTESTED SET, both for the same reason: the
  // rule's own premise is not in any record this product can receive, and the
  // vertical is not one it serves.
  //
  // "Nuclear Facility IT Intrusion" asked for `nuclear.*facility.*intrusion`,
  // `reactor.*control.*unauthori[sz]ed` and `stuxnet.*pattern`. Nothing writes
  // those: a log says a value was written to a register, not that a reactor was
  // attacked, and "stuxnet pattern" is an analyst's conclusion. Probed against
  // real OT records — Zeek modbus.log, Snort and Suricata SCADA signatures,
  // Nozomi, Claroty and a DNP3 gateway — it reached none of them, and a decoy line
  // containing both "nuclear" and "facility" correctly reached nothing either. The
  // observable half of this ground is `ICS Protocol Command Injection`, rewritten
  // in the same release onto the write an IDS or OT monitor has flagged.
  "Nuclear Facility IT Intrusion": null,
  // "Aviation Ground Systems Unauthorized Command" is the same shape —
  // `ACARS.*unauthori[sz]ed`, `ADS-B.*inject`, `air.*traffic.*control.*spoof`. It
  // DID fire in a probe, on a line composed for the probe; no real ACARS or ASMGCS
  // record was available to write, and inventing the vendor's wording to keep a
  // rule is how prose chains got here in the first place. Withdrawn rather than
  // kept on a self-fulfilling test. `Satellite Ground Station Unauthorized
  // Command` already duplicated most of its ground.
  "Aviation Ground Systems Unauthorized Command": null,
  // ── 2.1379.0 ─────────────────────────────────────────────────────────────
  // THE MAIL-SPOOFING CLUSTER, measured against eleven real mail-gateway, DNS and proxy
  // records before anything was touched. TWO RENAMES AND ONE WITHDRAWAL.
  //
  // "DMARC/SPF/DKIM Failure on Internal Domain Spoof" was named for the finding that
  // costs small businesses money and could not fire: its chains wanted
  // `SPF.*fail.*corporate.*sender` and `DKIM.*fail.*company.*domain`, and a mail
  // gateway has no idea which domain is "corporate". Measured, a spoof of the owner's
  // address to the accounts-payable clerk and a supplier's genuinely misconfigured
  // invoice mail reached the SAME generic alert. The discriminator was in the record
  // all along — the From domain EQUALS the recipient domain — which a back-reference
  // compares without any list of the customer's domains.
  "DMARC/SPF/DKIM Failure on Internal Domain Spoof": "Somebody Is Sending Mail as Your Own Domain",
  // "Homograph Domain Attack" asked a proxy to name the technique. `xn--` is in the
  // record; "lookalike" is a comparison against the domains the business uses, which
  // this product does not hold. Renamed to the half it can see: a punycode host asking
  // somebody for a password.
  "Homograph Domain Attack": "Someone Reached a Sign-In Page on a Punycode Domain",
  // "Typosquatted Internal Domain Resolution" wanted the same comparison with no
  // observable half at all — a string distance between the queried name and domains
  // this product does not know. Withdrawn, and the missing capability named: an asset
  // or domain inventory, the same one `AWS Elastic IP Reassigned to Unknown Instance`
  // wanted in 2.1377.0.
  "Typosquatted Internal Domain Resolution": null,
  // ── 2.1378.0 ─────────────────────────────────────────────────────────────
  // THE MICROSOFT 365 CONSENT AND TOKEN CLUSTER, measured against eleven real Entra ID
  // and Microsoft 365 audit records before anything was touched. FOUR WITHDRAWALS, all
  // four unfirable, and one gap closed that mattered more than any of them.
  //
  // The library held FOUR rules for OAuth consent. Two read what Entra writes and fire;
  // two could not. One wanted a judgement in English — `OAuth.*app.*excessive
  // .*permission`, `OAuth.*dangerous.*scope.*grant` — and the other wanted the literal
  // string "OAuth", which an Entra consent record does not contain at all: it writes
  // `Consent to application` and `ConsentAction.Permissions`.
  "OAuth Application with Excessive Permissions Granted": null,
  "OAuth Application Excessive Scope Grant": null,
  // And TWO rules for token replay that asked a single record to state a comparison
  // across two. The provider publishes that verdict — `riskEventType: anomalousToken`,
  // `tokenIssuerAnomaly`, `invalid_grant` — and `OAuth Token Abuse - Refresh Token
  // Reuse` reads it. The interception rule is not replaceable at all: an authorization
  // code is stolen between two parties that log nothing here.
  "OAuth Token Theft and Replay": null,
  "OAuth Token Theft via Authorization Code Interception": null,
  //
  // NOT retired, and the note in the 2.1142.0 block below says why: `Azure Suspicious
  // OAuth Application Consent` looks like a subset of `Azure AD OAuth Application
  // Consent Granted` on its message regex, and is not, because its first condition is
  // a field gate on category "AuditLogs" that invariant 579 pins by name. It was
  // withdrawn once on that comparison and the withdrawal had to be reversed. Both fire
  // on an illicit consent, which is two alerts for one event — recorded as a known
  // cost rather than fixed by deleting the field-gated one a second time.
  // ── 2.1377.0 ─────────────────────────────────────────────────────────────
  // THE AWS DISK-IMAGE AND CREDENTIAL CLUSTER, measured against eleven real CloudTrail
  // and GuardDuty records before anything was touched.
  //
  // "AWS EC2 Snapshot Exfiltration" was named for the right finding and read the
  // wrong thing. Its pattern `ModifySnapshotAttribute.*add.*userId` looks like it
  // inspects the grantee; in fact `sourceIPAddress` supplies "add" and `userIdentity`
  // supplies "userId" on EVERY CloudTrail record, so the chain was satisfied by the
  // envelope — and it fired on the REMEDIATION, somebody taking a public share back.
  // Renamed to what it now reads: the direction and the grantee.
  "AWS EC2 Snapshot Exfiltration": "A Disk Image Was Shared Outside This AWS Account",
  // "AWS EC2 Snapshot Copied to Another Account" was the same finding written a second
  // time, with five chains all demanding the record SAY the destination was external.
  // CloudTrail writes a twelve-digit account id; "external" is arithmetic on it.
  "AWS EC2 Snapshot Copied to Another Account": null,
  // "AWS Access Key Used from New Geographic Location" asked for a word about HISTORY
  // that no record carries and this engine cannot supply. GuardDuty computes that
  // baseline per account and publishes the verdict, so the rule now carries it and
  // names the key to rotate.
  "AWS Access Key Used from New Geographic Location": "AWS Says One of Your Access Keys Is Being Misused",
  // "AWS Elastic IP Reassigned to Unknown Instance" needed an instance inventory and a
  // record of which address belongs where. This product keeps neither, and moving an
  // elastic IP is what every blue/green deployment does.
  "AWS Elastic IP Reassigned to Unknown Instance": null,
  // ── 2.1376.0 ─────────────────────────────────────────────────────────────
  // TWO RENAMES AND ONE WITHDRAWAL, all three because the name promised a judgement or
  // a measurement the product cannot make.
  //
  // "PII Data Access by Third-Party Vendor" required the log to state that the access
  // was beyond the vendor's SCOPE or their CONTRACT. A contract is a document in
  // somebody's drawer, not a field in an audit record, and this product ingests no
  // vendor register — so the rule was unfirable by construction. What IS in the record
  // is who: Microsoft writes `#EXT#` into a guest's own UPN and `UserType: 2` on the
  // event. Measured, a contractor downloading `customer-master-list.xlsx` out of
  // `/sites/Finance` reached NOTHING. Renamed to what it can see.
  "PII Data Access by Third-Party Vendor": "External or Guest Account Took Company Data",
  // "Financial Application Admin Access After Hours" had four chains demanding the log
  // say `after hours`, `night` or `weekend`, and NOT ONE CONDITION READ A CLOCK —
  // `ruleLogic.timeCondition` has no reader in the correlation engine, which is why
  // `Off-Hours Access to Sensitive Systems` ships disabled. A title promising a clock
  // the product does not have is worse than no rule, because it reads as coverage.
  // Renamed to the half it can answer; business hours are recorded as a named lead.
  "Financial Application Admin Access After Hours": "Financial Application Administrator Signed In",
  // "Third-Party Vendor Access Anomaly" was six chains about an ANOMALY, with a
  // description saying it exists to trigger a SOAR review — a workflow hook bolted to
  // a detection that could not fire. The observable half is the renamed rule above.
  "Third-Party Vendor Access Anomaly": null,
  // ── 2.1372.0 ─────────────────────────────────────────────────────────────
  // FOUR WITHDRAWALS, measured against ten real records before anything was touched.
  //
  // Three rules were ONE finding written three times — somebody being made an
  // administrator in a business application — each in prose, each naming its own
  // vendors, and all three firing on nothing. Measured against five real grants
  // (Confluence `SYSTEM_ADMIN`, Jira "User granted global permission", Zendesk "Role
  // changed from End user to Administrator", GitHub `org.update_member permission=
  // admin`, GitLab `change_access_level … to=Owner`), not one reached ANY rule in the
  // library. For a business that runs on SaaS that is the privilege escalation that
  // matters, and nothing was watching it. The survivor —
  // `Confluence/Jira Admin Privilege Abuse` — is rewritten platform-neutral, because
  // the finding is.
  "Zendesk/ServiceNow Admin Privilege Abuse": null,
  "Git Repository Admin Access": null,
  // "VPN Exit Node Geo-Mismatch with Profile" compared a login against a PROFILE this
  // engine does not keep: no per-user location baseline, no travel calendar, no
  // exception register. The provider verdicts that answer the same question are read
  // by `First-Time Country Login for Organization` and `Impossible Travel Login
  // Detected`, both rewritten onto that evidence earlier in this series.
  "VPN Exit Node Geo-Mismatch with Profile": null,
  // "Firewall Zone Bypass via Tunneling" asked a firewall to report that its own zone
  // policy had been circumvented. Every tunnelling technique a SIEM can see already
  // has a rule on the evidence — DNS, ICMP, SSH, GRE, IPv6 and non-standard port —
  // so this added a seventh name for the category and no evidence of its own.
  "Firewall Zone Bypass via Tunneling": null,
  // ── 2.1369.0 ─────────────────────────────────────────────────────────────
  // TWO WITHDRAWALS from the volumetric family, where four rules shared one defect:
  // a threshold rule whose PATTERN demanded the conclusion the threshold exists to
  // compute. A product that can say "volume anomaly" has already done the counting,
  // which is exactly when the threshold is unnecessary — so each rule could only fire
  // on records that made it redundant, and on the ordinary records it was built for it
  // fired on nothing. Two of the four were fixed to count real records; these two
  // could not be.
  //
  // "Anomalous Data Transfer Volume for User" waited for a UEBA verdict at threshold 1.
  // This product computes no per-user baseline and no customer telemetry carries one,
  // so the premise existed on neither side. The counting it was reaching for is done
  // by `Abnormal Data Access Volume by User`, fixed in this release.
  "Anomalous Data Transfer Volume for User": null,
  // "Low-Volume Periodic Beaconing" is a LIMIT rather than a defect. The finding is
  // interval regularity — a beacon is recognised by connections arriving every n
  // seconds, not by how many — and this engine evaluates a window and a count with no
  // inter-arrival analysis. Its own pivots said so: `groupBy dst_ip, uniqueField
  // src_ip, threshold 5` is "five of our hosts talked to the same outside address",
  // which describes Microsoft Update. Deliberately NOT replaced with a loosened
  // version: coverage for this technique stays with the rules that read a NAMED
  // indicator rather than a rhythm.
  "Low-Volume Periodic Beaconing": null,
  // ── 2.1367.0 ─────────────────────────────────────────────────────────────
  // THREE WITHDRAWALS from the phishing-delivery family, all measured against nine
  // real mail-gateway records before anything was touched.
  //
  // "Reply-Chain Phishing Attack" and "Email Thread Hijacking Attack" were the same
  // finding written twice, in the same shape — four and six wildcard prose chains,
  // each waiting for a gateway to call a message a reply-chain hijack. Neither fired
  // on either real record. The survivor keeps the name people search for and is
  // rewritten onto the subject line and the authentication result.
  "Reply-Chain Phishing Attack": null,
  // "GenAI-Assisted Phishing Content Detected" asked a log to state that a message
  // was written by a model. No gateway publishes that verdict because none can, and
  // the one heuristic the rule named — "no typos" — describes most legitimate
  // business mail. What is underneath is phishing, which several rules read on
  // evidence that does exist.
  "GenAI-Assisted Phishing Content Detected": null,
  // "Spear Phishing with LinkedIn Reconnaissance" needed to know which social network
  // the attacker read first. A mail gateway sees a message, this product ingests no
  // LinkedIn telemetry, and whether a phish was researched is an attribution
  // judgement made after the incident rather than a property of the event.
  "Spear Phishing with LinkedIn Reconnaissance": null,
  // ── 2.1363.0 ─────────────────────────────────────────────────────────────
  // WITHDRAWN. "Harvest Now Decrypt Later (HNDL) Exfiltration" asked a log to
  // announce an adversary's intention and its time horizon — whether captured
  // ciphertext is being stored against a future cryptanalytic break is not a property
  // of any event, and its threshold of 100 counted a record that does not exist. The
  // observable part, somebody copying traffic, belongs to the two rules this release
  // fixed instead: the mirror-session half of `Unauthorized Network Tap Detected`,
  // which had been asking the switch to agree its own configuration was unauthorised,
  // and `Network Sniffer or Packet Capture Running`, which described a capture by its
  // side effects rather than its command line.
  "Harvest Now Decrypt Later (HNDL) Exfiltration": null,
  // ── 2.1358.0 ─────────────────────────────────────────────────────────────
  // RENAMED. "Duo MFA Bypass or Fraud Detected" worked — probed against Duo's Admin
  // API record and its syslog form, both fired. What it could not do is read anybody
  // else: Okta's own verdict that a sign-in came from a phishing site
  // (`FastPass declined phishing attempt`) reached NOTHING anywhere in the library,
  // and neither did Entra's fraud-alert activity `Fraud reported - user is blocked
  // for MFA`. A person pressing the fraud button is the same finding whoever sells
  // the prompt, so the rule is named for the finding now.
  "Duo MFA Bypass or Fraud Detected": "MFA Request Reported as Fraud",
  // WITHDRAWN. "Payment Card Data Accessed in Bulk" was five wildcard prose chains
  // and a duplicate. Probed against five real bulk-card records — a pgaudit SELECT of
  // twenty thousand rows from a cardholder table, a postgres COPY of card numbers to
  // a file, a MySQL query with LIMIT 50000, an RDS audit record, and an Oracle MICROS
  // "Credit Card Batch Detail" report of 18,422 rows — it fired on NONE of them,
  // while `PCI DSS Cardholder Data Environment Anomaly` and `Database Bulk Data
  // Export` read four each. The one record all three missed (the COPY to a file) is
  // read by those two now.
  "Payment Card Data Accessed in Bulk": null,
  // ── 2.1356.0 ─────────────────────────────────────────────────────────────
  // RENAMED, both of them, after nine real DLP records from six vendors were probed
  // against the whole library and the library got all nine wrong.
  //
  // "Credit Card Data in Unencrypted Email" required a mail word. It therefore MISSED
  // a Trellix endpoint record whose only text is `ViolatedRuleName=Credit Card
  // Numbers, Action=Block`, and it matched a Google DRIVE record on the four letters
  // in `"actor":{"email":` — reporting a Drive sharing block as data in an email. The
  // rule now asks whether a card policy was MATCHED on data in motion — which every
  // vendor states, and which a permitted transfer under no policy, a quarantine's
  // lifecycle records and an administrator editing the policy do not — and the name no
  // longer promises a channel the evidence does not carry. Nor does it promise a
  // block: a real Symantec record matches the card policy and lets the message go,
  // which is the worse outcome of the two.
  "Credit Card Data in Unencrypted Email": "Payment Card Data Matched by DLP",
  // "DLP Policy Triggered - Credit Card Numbers in Email" was five wildcard prose
  // chains and fired on none of the nine. Rewriting it as a card rule would have
  // duplicated the rule above, so it was moved onto the finding the corpus showed
  // nobody owned: the DLP block a human UNDID. Microsoft 365 writes `DlpRuleUndo`
  // with `Actions:["Override"]`, Mimecast releases the held message, Forcepoint logs
  // `action=released` — and before this release the only rule that read any of them
  // was the Slack DLP rule, which called an Exchange override a Slack channel share.
  "DLP Policy Triggered - Credit Card Numbers in Email": "DLP Block Overridden by a User",
  // ── 2.1355.0 ─────────────────────────────────────────────────────────────
  // "Continuous Verification Failed - Risk Score Spike" — WITHDRAWN. A numeric
  // risk score nothing logs in those words and this product does not compute, and
  // a duplicate besides: measured on a real high-risk Entra sign-in, `Azure AD
  // Risky Sign-In` and `Account Compromise Confirmed - Force Reset Trigger` both
  // fired and this rule did not.
  "Continuous Verification Failed - Risk Score Spike": null,
  // RENAMED. "Device Trust Score Drop Below Threshold" waited for a trust score to
  // drop; Entra, Intune, Jamf and Workspace ONE all publish a BOOLEAN instead, and
  // the finding is not the score but that a sign-in from a device answered
  // non-compliant SUCCEEDED anyway.
  "Device Trust Score Drop Below Threshold": "Non-Compliant Device Allowed to Sign In",
  // ── 2.1349.0 ─────────────────────────────────────────────────────────────
  // RENAMED, twice over, because both old names claimed knowledge the log does not
  // carry and both fired on nothing.
  //
  // "Database Connection from Unexpected Subnet" needed to know which subnets are
  // approved; no PostgreSQL line says, and this product ingests no asset inventory.
  // What every database DOES state is the peer in the line where it accepts the
  // connection, so the rule reads that and tests the address.
  "Database Connection from Unexpected Subnet": "Database Accepted a Connection from the Public Internet",
  // "Cassandra / Elasticsearch Unauthenticated Access" waited for a cluster to say
  // "no auth". Measured, the library had this exactly backwards: the audit record
  // GRANTING access to `_anonymous` raised nothing, while the record DENYING an
  // anonymous request raised two CRITICALs. The rule now reads the grant, and the
  // name says what it detects.
  "Cassandra / Elasticsearch Unauthenticated Access": "Data Store Answered an Unauthenticated Request",
  // ── 2.1347.0 ─────────────────────────────────────────────────────────────
  // RENAMED. "Data Exfiltration via GitHub / GitLab Repository" watched for a git
  // host to call a push sensitive, which none does, and a push is the wrong event
  // anyway — developers push all day and an audit log cannot see the diff. The
  // moment a platform DOES state plainly is the one where the code stops being
  // private: `repo.access` with `visibility: public`, `project_export_started`, a
  // transfer out of the organisation. Measured, the export reached no rule (the
  // GitLab parser was calling every line from that product a security finding) and
  // the repository going public raised only `Google Drive Permissions Shared
  // Externally`, which read `"visibility":"public"` without checking the product.
  "Data Exfiltration via GitHub / GitLab Repository": "Source Repository Made Public or Exported",
  // ── 2.1345.0 ─────────────────────────────────────────────────────────────
  // "Default Password in Use on Network Device" — WITHDRAWN as a duplicate of
  // `Default Credentials Used on Network Device`, which reads the evidence a log
  // can carry (a default password visibly accepted, or a factory account name)
  // rather than asking a switch to say that the password was the factory one.
  // Measured on `Accepted password for ubnt from …`: that rule fires, this one
  // never did.
  "Default Password in Use on Network Device": null,
  // ── 2.1343.0 ─────────────────────────────────────────────────────────────
  // Three rules whose premise was a fact no log carries. A SIEM is not told who
  // resigned, who is on a performance plan, or whose statement of work ended;
  // this product ingests no HR or procurement feed, so those rules could not be
  // satisfied by any source a customer has.
  //
  // "Data Hoarding Prior to Resignation" — WITHDRAWN. A duplicate of
  // `Departing Employee Data Staging`, which does the serviceable version: it
  // reads a DLP or UEBA product's OWN departing-employee tag beside a
  // data-movement event.
  "Data Hoarding Prior to Resignation": null,
  // "Disgruntled Employee Access Pattern" — WITHDRAWN. It wanted
  // `grievance.*filed`, `disciplinary.*action` and `HR.*flag` in a security log.
  // The equivalent tag a product does write — Code42's
  // `watchlist=HIGH_RISK_EMPLOYEE`, Varonis's at-risk list — is folded into
  // `Departing Employee Data Staging` in the same commit.
  "Disgruntled Employee Access Pattern": null,
  // RENAMED, because the rule could not know the thing it accused people of.
  // "Contractor Account Access After Contract End" needed a contract end date;
  // what a log states is the platform's own verdict — 4625 status 0xC0000072 or
  // 0xC0000193, Kerberos 0x12, pam_unix's `account has expired`, Okta's
  // USER_STATUS_DEPROVISIONED. Every one of those was either unread or reported
  // as an ordinary mistyped password.
  "Contractor Account Access After Contract End": "Disabled or Expired Account Still Being Used",
  // RENAMED for the same reason. This rule counts a hundred file downloads by one
  // user in an hour, which is a fact; "Before Resignation" is not, and the alert
  // title said "Potential Departing Employee" about a named person on the
  // strength of a download count.
  "High Volume File Download Before Resignation": "High Volume File Download by One User",
  // ── 2.1338.0 ─────────────────────────────────────────────────────────────
  // "Evidence Destruction - Secure Delete Tool" — WITHDRAWN as a duplicate of
  // "Anti-Forensics Tool Detected", which claims the same tools at the same
  // severity and is the one that fired. Its own five branches each required the
  // log to editorialise about evidence and matched none of the five tools' real
  // command lines.
  "Evidence Destruction - Secure Delete Tool": null,
  // RENAMED. "Email Auto-Forward to External Domain" read as the per-mailbox
  // case, which its sibling "Email Forwarding Rule Created to External Domain"
  // already owns. Rewritten onto the ORGANISATION-level switch — Set-RemoteDomain
  // -AutoForwardEnabled, the outbound spam policy's AutoForwardingMode, Google's
  // admin CHANGE_EMAIL_SETTING — which nothing in the library was reading. The
  // row is renamed in place so its alert history follows it.
  "Email Auto-Forward to External Domain": "Tenant-Wide External Auto-Forwarding Enabled",
  // ── 2.1335.0 ─────────────────────────────────────────────────────────────
  // "Browser Extension Persistence Installation" — WITHDRAWN. Its five branches
  // wanted the log to name the product, the mechanism and the intent at once;
  // Windows writes a registry value. Measured against the two real forms — the
  // `ExtensionInstallForcelist` policy write and the `Extensions\<id>\update_url`
  // side-load key — it fired on neither, and nor did anything else in the
  // library. `Malicious Browser Extension Installed` reads both now.
  "Browser Extension Persistence Installation": null,
  // ── 2.1325.0 ─────────────────────────────────────────────────────────────
  // "User Accessing Unusual Number of Distinct Resources" — WITHDRAWN because
  // it could not count and did not discriminate. Its uniqueField resolved to ""
  // on all fifteen corpus lines it matched; switching to `object_key` changed
  // nothing, because the lines it matches are a PLC block download, a model
  // download, a password retrieval and a threat-feed update — not resource
  // accesses. Three rules whose pivots do resolve already make the claim.
  "User Accessing Unusual Number of Distinct Resources": null,
  // ── 2.1323.0 ─────────────────────────────────────────────────────────────
  // Two prose password-spray rules, measured against five real Entra failures
  // and an Okta one: neither fired on any of them, while the two rules that
  // read what the products write covered all six. The Azure one also carried
  // `uniqueField: "target_user"`, which resolves through `user.target.name` —
  // a field an Entra sign-in does not populate, because the subject IS the
  // target — so its distinct count was zero on every candidate regardless.
  "Azure AD Password Spray via REST API": null,
  "Password Spray Against Cloud Identity Provider": null,
  // …and two after-hours rules, in two packs, making one claim neither could
  // make. Business hours are a property of the TENANT, not of the record; the
  // engine has no reader for `ruleLogic.timeCondition` yet, which is why
  // `Off-Hours Access to Sensitive Systems` — the one rule that states the
  // mechanism honestly — ships disabled waiting for one.
  "After-Hours Admin Activity": null,
  "After-Hours Administrative Activity": null,
  // ── 2.1320.0 ─────────────────────────────────────────────────────────────
  // "Suspicious Email Forwarding Rule" — WITHDRAWN as the third rule on one
  // event and the one still carrying `@(?!company)`, a hardcoded guess at the
  // customer's own domain. It raised CRITICAL on any forward whose destination
  // domain was not literally "company", which includes forwarding to a
  // colleague. The one thing it caught that the survivor did not — Google
  // Workspace's `email_forwarding_out_of_domain` — is folded into
  // `Email Forwarding Rule Created to External Domain` in the same commit,
  // which now compares the actor's domain with the destination's.
  "Suspicious Email Forwarding Rule": null,
  // ── 2.1317.0 ─────────────────────────────────────────────────────────────
  // FOUR RULES FOR ONE EVENT: somebody touched a decoy. They sat in three packs
  // — pack03, pack07 and pack11 — written by different hands, and between them
  // they carried twenty-two branches of which exactly ONE was live: the two
  // decoy filenames in "Honey File Accessed", which are folded into the
  // survivor. Everything else asked a file-audit or firewall record to describe
  // the asset as a decoy, which is knowledge only the site has.
  //
  // `Honeypot / Canary Token Triggered` is the survivor — already the survivor
  // of five, now of nine — and it was itself dark on the appliance a small
  // business actually buys: a Thinkst Canary writes `[Canary] Incident: Shared
  // File Opened`, which raised nothing anywhere in the library. Fixed in the
  // same commit as these withdrawals, so the coverage moves before the rules
  // holding the ground are removed.
  "Honey File Accessed": null,
  "Honeyfile Access Detected": null,
  "Canary File Accessed - Data Exfiltration Alert": null,
  "Honeynet Traffic - Internal Attacker Detected": null,
  // ── 2.1312.0 ─────────────────────────────────────────────────────────────
  // "Additional Cloud Credentials Added to Identity" — WITHDRAWN as a measured
  // duplicate. Probed against four real credential-addition records (Entra
  // certificates-and-secrets, Entra add-service-principal-credentials, AWS
  // CreateAccessKey, GCP CreateServiceAccountKey) it fired on NONE of them,
  // while five other rules between them covered all four. Its branches each
  // wanted the log to name the cloud and narrate the action; CloudTrail writes
  // an eventName and Entra writes an operationName.
  "Additional Cloud Credentials Added to Identity": null,
  // ── 2.1309.0 ─────────────────────────────────────────────────────────────
  // "Audit Log Configuration Changed" — WITHDRAWN as a pure duplicate, measured
  // rather than assumed. Probed against six real Windows audit-tampering lines
  // it fired on exactly one (a 4719) which `Windows Audit Policy Disabled or
  // Weakened` already raised — along with the auditpol, wevtutil and auditd
  // forms this rule missed. It also fired on audit policy being STRENGTHENED, at
  // HIGH; that defect was fixed in the survivor.
  "Audit Log Configuration Changed": null,
  // "Audit Log Sequence Gap Detected" — WITHDRAWN because the premise cannot be
  // served by a pattern rule. A sequence gap is an ABSENCE computed by the
  // collector, not an event any device emits, so all six branches waited for a
  // product to write `audit log sequence gap`. The adjacent real events are
  // covered by `Log Clearing Detected`, `Linux Auditd Stopped or Disabled` and
  // the log-size branch added to `Windows Audit Policy Disabled or Weakened`.
  "Audit Log Sequence Gap Detected": null,
  // ── 2.1302.0 ─────────────────────────────────────────────────────────────
  // "Firewall Admin Login Failure" — WITHDRAWN as the noisier of two adjacent
  // rules making one claim. It sat immediately after
  // `Network Device Admin Login Failure` in the same file and shared five of its
  // eleven branches verbatim, with the same severity, the same technique
  // (T1110.001) and the same category — but at threshold 1 rather than 3 from
  // one source, so one mistyped password raised a HIGH.
  //
  // Withdrawn on measurement rather than on the duplication alone. It fired on a
  // web application's `Authentication failed: Invalid credentials for user
  // jdoe`, on a printer's `login denied - incorrect username or password for
  // user guest`, and on a vCenter SSO failure that
  // `vSphere/ESXi Unauthorized Management API Access` already owns — while
  // MISSING Cisco ASA's `AAA user authentication Rejected … user = admin` and
  // PAN-OS's `auth-fail`, the two vendors its name was about. The survivor was
  // rewritten to require an admin subject AND a device marker.
  "Firewall Admin Login Failure": null,
  // ── 2.1300.0 ─────────────────────────────────────────────────────────────
  // "NAS/File Server Ransomware Encryption" — WITHDRAWN, and withdrawn on
  // measurement rather than on taste. Its six branches each required the log to
  // narrate the conclusion: `NAS.*file.*encrypt.*bulk`,
  // `file.*server.*share.*encrypt.*ransomware`, `CIFS.*share.*mass.*encrypt`.
  // No file server writes "ransomware", "mass" or "bulk" about itself, and at
  // threshold 500 in five minutes it had never fired.
  //
  // It was not replaced, because the event is already covered THREE times. Five
  // real lines were probed — a Windows 5145 with `Relative Target Name:
  // payroll.xlsx.lockbit`, a 4663 writing `HOW_TO_DECRYPT.txt`, an smbd_audit
  // `renameat` to `.locked`, and a Synology rename event — and every one of them
  // raised `Ransomware Indicator`, `Ransomware Note File Dropped` or
  // `Ransomware File Extension Mass Rename`. A fourth rule on the same event
  // would raise the multiplicity this repo measures and buy no detection; the
  // note in `Ransomware File Extension Mass Rename` records the same
  // de-duplication being done once already.
  "NAS/File Server Ransomware Encryption": null,
  // "Firewall Rule Change Increases Attack Surface" — WITHDRAWN as a duplicate
  // claim. Its five branches (`firewall.*rule.*add.*any.*inbound`,
  // `ACL.*change.*source.*any.*allow`, `firewall.*policy.*broadening`) were the
  // same any-any allow rule that "Firewall Policy Modified - Permissive Rule
  // Added" claims, written in the same prose style, and both stood UNTESTED
  // against the whole corpus. One of the two was rewritten to read the vendors'
  // own config syntax; keeping the other would mean two alerts per event from
  // two rules with one detection between them.
  "Firewall Rule Change Increases Attack Surface": null,
  // ── 2.1297.0 ─────────────────────────────────────────────────────────────
  // "Backup Schedule Modification" — RENAMED. Its five branches each required
  // the log to say "unauthorized", "suspicious" or "unauthorised" about itself
  // (`backup.*schedule.*modify.*unauth`), and it stood UNTESTED against the
  // whole scenario corpus. The rewrite reads a snapshot, replication or
  // retention schedule being switched off, vendor-agnostically, so the name now
  // says what it detects: a protection removed, not a schedule "modified".
  "Backup Schedule Modification": "Backup or Snapshot Protection Removed",
  // ── 2.1284.0 ─────────────────────────────────────────────────────────────
  // "Google Workspace Super Admin Activity" — RENAMED, not withdrawn. Its five
  // branches each required the log line to contain the product's marketing name
  // (`Google.*Workspace.*super.*admin.*action`, `GSuite.*super.*admin.*login`,
  // `GWS.*super.*admin.*critical.*change`), and a Reports API record says
  // `admin#reports#activity` and `GRANT_ADMIN_PRIVILEGE` — never "Google
  // Workspace". It stood UNTESTED. The rewrite reads the operation and the
  // granted privilege, so the name now says what it detects: a grant, not
  // "activity".
  "Google Workspace Super Admin Activity": "Google Workspace Super Admin Granted",
  // ── 2.1282.0 ─────────────────────────────────────────────────────────────
  // "IoT Device Default Credential Access" — withdrawn, not renamed.
  //
  // Every branch demanded the word "iot" or "device" in the log line itself
  // (`admin.*admin.*login.*iot`), and no camera, NVR, thermostat or MQTT broker
  // writes that about itself. Measured silent against nine real
  // default-credential logins. The technique it claimed (T1078.001) is covered
  // by "Default Credentials Used on Network Device", which was rewritten in the
  // same release to read the credential instead of the category noun — so this
  // is withdrawn rather than renamed into it: the survivor already exists under
  // its own name, and mapping onto an existing name would leave the tenant with
  // two rows for one detection.
  "IoT Device Default Credential Access": null,
  // ── 2.1224.0 ─────────────────────────────────────────────────────────────
  // The lateral-movement cluster, three pairs.
  //
  // `RDP Enabled via Registry Modification` and `Remote Desktop Enabled on a
  // Host` are not merely similar — they read the SAME REGISTRY VALUE,
  // fDenyTSConnections set to zero, at the same severity and threshold. One
  // detection, two names, two alerts. The survivor is the one that handles the
  // spellings a real log uses: (0x0), value 0, /d 0, false, -Value 0.
  //
  // The two At.exe rules were both entirely prose. Between them they wanted
  // at.exe beside remote and exec, or lateral and movement, or move and
  // lateral, as separate words in one command line — and a command line is not
  // a sentence. The at command has one syntax worth detecting and it is
  // unmistakable: a UNC target.
  //
  // The two RDP brute-force rules both counted failures per source IP, so one
  // password spray raised two alerts eight and ten attempts in. The survivor
  // was the better built; the retired rule's FIREWALL lane — blocked
  // connections to 3389, the same attack seen from the network rather than the
  // host — went across before deletion.
  "At.exe Job Creation for Lateral Movement": "At.exe Scheduled Task for Lateral Movement",
  "RDP Brute Force Attack": "RDP Brute Force - Repeated Failed Logons",
  "RDP Enabled via Registry Modification": "Remote Desktop Enabled on a Host",

  // ── 2.1220.0 ─────────────────────────────────────────────────────────────
  // FIVE rules on cryptomining, four of them prose. `Cryptomining Activity` is
  // the one that was built on evidence — miner binaries, pool domains, the
  // stratum protocol, cryptonight — and it catches the miner wherever it runs,
  // including inside a cloud VM. `Cryptocurrency Miner Process Detected` was a
  // strict subset of it: xmrig.*mining.*detected where the survivor reads xmrig.
  //
  // The two CLOUD cryptojacking rules are retired into it for a harder reason
  // than redundancy. Both were prose, and there is no honest pattern to replace
  // them with: what separates cryptojacking from an ML team's Tuesday is a
  // principal launching GPU instances it does not normally launch, which is a
  // baseline question, not a pattern question — the same trap as the hypervisor
  // rule that promised to know which IP was unexpected. The provider's own
  // verdict IS a pattern, and that lane now belongs to `Cloud Provider
  // Cryptomining Finding` (renamed from the GuardDuty-specific rule and taught
  // the finding-type strings all three clouds actually emit).
  "Cryptocurrency Miner Process Detected": "Cryptomining Activity",
  "Cryptojacking via Cloud Resources": "Cryptomining Activity",
  "Cloud Compute Resource Hijacking for Cryptomining": "Cryptomining Activity",
  "AWS GuardDuty Finding - Cryptocurrency Mining": "Cloud Provider Cryptomining Finding",

  // ── 2.1216.0 ─────────────────────────────────────────────────────────────
  // The cloud IAM overlaps, taken on because last release's multiplicity went
  // UP — 1.43 to 1.44 — when five newly-firing cloud rules landed beside the
  // broader IAM rules that already covered the same events. Reporting that and
  // leaving it would have been the easy half.
  //
  // THREE GCP rules fired on one SetIamPolicy carrying allUsers, at two
  // severities, saying the same thing. The two survivors now hold DISJOINT
  // lanes: a PUBLIC principal belongs to `GCP IAM Policy Overly Permissive
  // Binding`, and a privileged role granted to a NAMED principal belongs to
  // `GCP Privileged IAM Role Granted` (renamed from `GCP IAM Policy Modified`,
  // which promised any modification while only ever firing on a privileged or
  // public grant). A not_regex is what keeps the lanes apart rather than merely
  // narrowing one of them.
  //
  // `AWS IAM Policy Attached` was a strict subset of the rule it retires into:
  // one verb where that one reads ten, at high where that one is critical.
  //
  // `AWS IAM User Created (Cloud Audit)` existed only because two rules shared a
  // name and one was SUFFIXED rather than merged. Both fired on the same
  // CreateUser — one high, one medium — so an onboarding raised two alerts
  // disagreeing about how much it mattered. The survivor keeps medium:
  // provisioning an IAM user is expected during onboarding and is worth
  // reviewing, not paging.
  "GCP IAM Binding with Primitive Role": "GCP Privileged IAM Role Granted",
  "GCP IAM Policy Modified": "GCP Privileged IAM Role Granted",
  "AWS IAM Policy Attached": "AWS IAM Policy Privilege Escalation",
  "AWS IAM User Created (Cloud Audit)": "AWS IAM User Created",

  // ── 2.1213.0 ─────────────────────────────────────────────────────────────
  // Worked the CRITICAL end of the untested ledger rather than a technique
  // cluster: 68 rules shipped at the highest severity the product has, with
  // nothing in the suite able to say whether any of them fires.
  //
  // `Active Intrusion Confirmed Multi-Stage` is withdrawn with NO SURVIVOR, and
  // that is the honest outcome rather than a gap. Its branches read
  // `initial.*access.*confirmed.*AND.*lateral.*movement` — with AND as a literal
  // string the log would have to contain. But the deeper problem is not the
  // regex: a multi-stage intrusion is a conclusion drawn ACROSS events, which is
  // what the offense engine is for. No single log line says it, so no
  // pattern_match rule can detect it, and a critical rule that cannot fire is
  // worse than an absent one — it occupies the enabled count and reassures.
  //
  // `Cl0p Ransomware / MOVEit Campaign Indicators` was a plain duplicate of a
  // rule that already reads the campaign's actual artefacts (human2.aspx,
  // LEMURLOOT, CVE-2023-0669) while this one waited for the words cl0p and
  // ransomware to appear side by side.
  "Active Intrusion Confirmed Multi-Stage": null,
  "Cl0p Ransomware / MOVEit Campaign Indicators": "Cl0p Ransomware Data Exfiltration Before Encryption",
  // Not from the ledger — from running the batch through the pipeline, which is
  // still the only thing that finds these. A DeleteDBCluster raised BOTH cloud
  // logging rules, and chasing that turned up a critical false positive on
  // routine AWS housekeeping: the surviving rule paired a 40-character gap with
  // the token `cloudtrail`, which is the log's SOURCE and sits beside the
  // operation name in every CloudTrail record. DeleteBucket on a scratch bucket
  // and DeleteUser for an offboarded intern both raised CRITICAL "Cloud Logging
  // Disabled". This pair also co-fired on StopLogging; the survivor covers three
  // clouds, and the AWS-specific UpdateTrail form went across before deletion.
  "AWS CloudTrail Disabled": "Cloud Logging Disabled or Deleted",

  // ── 2.1207.0 ─────────────────────────────────────────────────────────────
  // Kerberoasting shipped THREE times and Pass-the-Hash twice, and in both
  // clusters the duplicates were not just redundant — they were wrong about
  // when to fire.
  //
  // Two of the three Kerberoasting rules matched a single 4769 with encryption
  // type 0x17 at THRESHOLD 1. Any AD estate with one legacy service account
  // issues RC4 service tickets all day, so both fired on ordinary Kerberos
  // traffic — and `Kerberos Ticket Anomaly - Unusual Lifetime` did it at
  // CRITICAL, under a name promising a lifetime check it never performed, filed
  // as T1558.001 (Golden Ticket) while reading T1558.003 (Kerberoasting)
  // evidence. Wrong name, wrong technique, wrong severity, duplicate pattern.
  //
  // Kerberoasting is a VOLUME attack: one RC4 ticket is Tuesday, five for one
  // principal inside the window is somebody walking the SPN list. The survivor
  // is the only one of the three that was built that way.
  //
  // The precise field spellings the retired rules carried — the JSON
  // TicketEncryptionType form, enc=RC4-HMAC, AuthenticationPackageName with
  // KeyLength 0 — went into the survivors first, because they match vendors the
  // survivors' looser Windows-prose branches did not.
  "Kerberoastable Service Account Targeted": "Kerberoasting Attack Detected",
  "Kerberoasting - RC4 Service Ticket Request (Event 4769)": "Kerberoasting Attack Detected",
  "Kerberos Ticket Anomaly - Unusual Lifetime": "Kerberoasting Attack Detected",
  "Pass-the-Hash - NTLM Network Logon with Zero Key Length": "Pass-the-Hash Detected",

  // ── 2.1204.0 ─────────────────────────────────────────────────────────────
  // Worked from `rules:promises` rather than by reading rules. That audit has
  // been in the tree the whole time, printing leads nobody had cleared; three
  // of the fifteen it names were the same defect found by hand in the macOS
  // family last release, and one was a rule whose name had lied since it was
  // written.
  //
  // `Group Policy Object Modified by Non-Admin` promised a principal check that
  // nothing in it performed, and every branch it had was already read — at
  // critical rather than high — by the rule it retires into. Its one uncovered
  // branch, Set-GPOPermission, is not a cmdlet at all: the real name is
  // Set-GPPermission, so that branch had never matched anything in its life.
  // The correct spelling went into the survivor first.
  //
  // Two more were renamed rather than retired, because the detections are real
  // and only the labels were wrong; the old names map here so existing
  // references still resolve.
  "Group Policy Object Modified by Non-Admin": "Group Policy Object Modification for Persistence",
  // Not from the audit — from running the fixes through the pipeline, which is
  // what has caught a duplicate in every batch. One 5136 event raised both this
  // and its survivor: same technique, same critical severity, same threshold,
  // and six branches identical word for word. Its GPP filenames were the part
  // worth keeping and went across first.
  "AD Group Policy Object Hijacking": "Group Policy Object Modification for Persistence",
  "Hypervisor Admin Console Access from Unexpected IP": "Hypervisor Shell or SSH Access Enabled",
  "Critical Vulnerability Exploited in Production": "Actively Exploited Critical Vulnerability",

  // ── 2.1200.0 ─────────────────────────────────────────────────────────────
  // The macOS family. One duplicate pair, and two rules whose NAMES described
  // something their patterns never looked at — a class the name audit cannot
  // catch, because it compares names to each other and never to behaviour.
  //
  // `macOS Cron Job via Launchctl Abuse` promised cron and mentioned it nowhere;
  // every branch was launchctl, which is T1569.001 and not a crontab at all.
  // `macOS Dock Persistence via Dylib Injection` promised the Dock and contained
  // no dock, no Dock plist, nothing dock-specific — generic dylib injection
  // filed under a name an analyst hunting dock persistence would trust and an
  // analyst hunting DYLD abuse would never find. Both are renamed rather than
  // retired: the detections are real, only the labels were wrong, and the old
  // names map here so existing references still resolve.
  "macOS Cron Job via Launchctl Abuse": "macOS Launchctl Service Execution Abuse",
  "macOS Dock Persistence via Dylib Injection": "macOS Dylib Injection via DYLD Environment Variables",
  "macOS Plist Persistence Mechanism": "macOS LaunchAgent / LaunchDaemon Persistence",

  // ── 2.1198.0 ─────────────────────────────────────────────────────────────
  // Two TRIPLICATE clusters, found by listing the library's rule names for one
  // technique instead of reading rules one at a time.
  //
  // Cron: FIVE rules, all T1053.003, all threshold 1, all matching one crontab
  // edit. Four were prose — hijack, malicious, unauthori[sz]ed, backdoor,
  // suspicious — and one of those wanted wget AND curl AND exec in that order,
  // which no command line has. `Cron Job Added by Non-Root User` is the same
  // defect `SSH Authorized Keys Added to Root` had last release: the name
  // promises a user check that nothing in the pattern performs.
  //
  // Startup folder: THREE rules, one technique, one threshold, and the same
  // prose chain written out three times, differing only in which words sat
  // between `AppData` and `Startup`.
  //
  // The survivors were chosen by pattern, not name. The cron survivor was the
  // only one built as surface AND write-evidence rather than as a chain; the
  // branches worth keeping from the retired four — auditd's key=cron_modify and
  // its PATH record, and crontab's own BEGIN EDIT — were carried across first.
  "Cron Job Added by Non-Root User": "Linux Cron Persistence - Crontab Modified",
  "Linux Cron Job Persistence Added": "Linux Cron Persistence - Crontab Modified",
  "Linux Cron Job Hijacking": "Linux Cron Persistence - Crontab Modified",
  "Cron Job Created for Persistence": "Linux Cron Persistence - Crontab Modified",
  "Startup Folder Backdoor Placed": "Windows Startup Folder Persistence",
  "Startup Folder Persistence Item Added": "Windows Startup Folder Persistence",

  // ── 2.1197.0 ─────────────────────────────────────────────────────────────
  // The persistence cluster shipped the same technique under two names five
  // times over. In every pair the two rules had the same technique id, the same
  // category and the same severity, so a single event raised two alerts and an
  // analyst had to read both to learn they said one thing.
  //
  // The pairs were not near-misses of naming. "Hijacked" and "Hijacking" differ
  // by one inflection; "Scheduled Task Created via API" and "Scheduled Task
  // Created via API (No schtasks.exe)" differ by a parenthetical that restates
  // the first four words. What made them survive this long is that the name
  // audit compares names and these ones look deliberate.
  //
  // Which of each pair survived was decided by the pattern, not the name. In
  // four of the five the retired rule was the prose chain and the survivor
  // already read evidence; the survivor was then rewritten anyway where it had
  // prose branches of its own, and the one branch worth keeping from a retired
  // rule (Schedule.Service…CreateTask) was carried across before deletion.
  "Systemd Service Unit File Backdoor": "Systemd Service Persistence on Linux",
  "Windows AppInit DLL Hijacking": "AppInit DLLs Persistence",
  "Scheduled Task Created via API (No schtasks.exe)": "Scheduled Task Created via API",
  "SSH Authorized Key Added": "SSH Authorized Keys Modified",
  "Screensaver Hijacking for Persistence": "Screensaver Hijacked for Persistence",
  // Found by running the persistence rewrites through the pipeline rather than
  // by reading names: a single certutil download raised FIVE alerts, and three
  // of them were generic LOLBin rules. This one was the weakest -- high where
  // the survivor is critical, and every network branch it had was already
  // covered there. Its two uncovered branches (rundll32 driving a javascript:
  // URI, and wmic process call create, which has no URL at all) were carried
  // into the survivor before this was deleted.
  "Living-off-the-Land Binary (LOLBin) Abuse": "LOLBAS Binary Chain with Network Access",

  // ── 2.1186.0 ─────────────────────────────────────────────────────────────
  // C2 over legitimate web services: one rule per CARRIER, eight of them, and
  // the two that worked showed why the other six could not.
  //
  // The carrier is a service the organisation genuinely uses, so the hostname
  // alone proves nothing — every one of these domains is in a proxy log all day
  // for good reasons. What betrays a dead drop is WHO is talking to it. A
  // browser sends a browser user-agent; python-requests, curl, Go-http-client,
  // WinHttp and a bare PowerShell web client do not, and none of them has any
  // business holding a Bearer token against a file-sync API.
  //
  // Both PROVEN rules in the family were built that way, and the six prose ones
  // were built the other way — asking a proxy log to contain the words command
  // and control, which no proxy log contains. Carriers are tokens now.
  "C2 via Cloud Service API (OneDrive/Dropbox)": "C2 over a Cloud Storage or File-Sync API",
  "C2 via Cloud Storage (S3/Blob/GCS)": "C2 over a Cloud Storage or File-Sync API",
  "C2 via Microsoft Graph API": "C2 over a Cloud Storage or File-Sync API",
  "C2 via Discord Webhook": "C2 or Exfiltration over a Chat Service Webhook",
  "C2 via Slack/Teams API": "C2 or Exfiltration over a Chat Service Webhook",
  // That survivor is a RENAME of a ninth carrier rule the first sweep missed.
  // "Slack / Teams Data Exfiltration via Webhook" was PROVEN, was already
  // reading Discord, Telegram and Zapier despite its name, and had the better
  // pattern — the webhook id as a long number, and a non-browser client. A draft
  // rewrote the Discord rule as the survivor instead; running it showed this one
  // firing on the same three lines, so the draft was thrown away and the PROVEN
  // rule renamed to what it actually covers. Two tokens came across: Discord's
  // channels API, which is the same dead drop without the word webhook in the
  // URL, and the office365 spelling of the Teams connector.
  "Slack / Teams Data Exfiltration via Webhook": "C2 or Exfiltration over a Chat Service Webhook",
  // The chat rule is not a consolidation for tidiness. A webhook endpoint exists
  // so a MACHINE can post into a channel with no user session, which is why
  // commodity stealers reach for it ahead of FTP and ahead of a hard-coded IP:
  // it is TLS to a domain no proxy blocks and no analyst questions.
  //
  // Two stayed separate because they are PROTOCOLS rather than carriers, and
  // both were rewritten on what the protocol actually puts on the wire.
  // "C2 Communication via WebSocket" reads the HTTP upgrade handshake, and
  // "C2 via IRC Protocol" reads NICK, JOIN, PRIVMSG and the 6667/6697 ports —
  // nothing legitimate speaks IRC on a corporate network any more, which makes
  // an old protocol a good detection rather than a stale one.

  // ── 2.1184.0 ─────────────────────────────────────────────────────────────
  // The compliance-framework layer, and the design question it kept posing.
  //
  // A rule named for a regulation describes a LEGAL CONSEQUENCE, not an event.
  // No log line says "this was a reportable GDPR breach" — that conclusion is
  // reached afterwards, by a person, from evidence. What each of these rules
  // did was ask a log line to make the lawyer's finding for it, in four `.*`
  // hops, and none of them could ever fire.
  //
  // The evidence they were reaching for is already read, better, by rules built
  // on the artifact: PII Mass Exfiltration Detected requires a bulk-export
  // MECHANISM and a regulated COLUMN NAME together; SOX Financial Data
  // Unauthorized Access reads SAP's BKPF and BSEG and Oracle's GL_JE_ tables;
  // Defense Contractor ITAR Data Exfiltration reads the marking stamped on the
  // file. Each took the tokens its duplicate had and nothing else did — a
  // journal entry posted to a CLOSED period, the words CMMC and DFARS, and the
  // European spelling of a customer record.
  "SOX Financial Record Tampering": "SOX Financial Data Unauthorized Access",
  "CMMC Cybersecurity Maturity Model Violation": "Defense Contractor ITAR Data Exfiltration",
  "GDPR Data Breach Indicator": "PII Mass Exfiltration Detected",
  //
  // Naming the regulation in the alert title is a REPORTING decision, not a
  // detection one, and this library keeps those apart. A compliance obligation
  // that IS an event keeps its rule: GDPR Data Subject Request Mishandling was
  // rewritten rather than retired, because a request running past its statutory
  // month is a fine waiting to happen and a small business without a privacy
  // team is exactly who misses it.
  //
  // And the threat-intelligence pair, from the same sweep. The first was a
  // strict duplicate — Connection to Known Malware C2 Infrastructure already
  // reads a feed, blocklist or IOC reporting a match, and names MISP, OTX and
  // Recorded Future directly. The second brought the exploit kits by name, and
  // they were folded in rather than dropped.
  "Threat Intelligence Feed IOC Match": "Connection to Known Malware C2 Infrastructure",
  "Known Exploit Kit Domain Access": "Connection to Known Malware C2 Infrastructure",
  // "Nation-State Actor Infrastructure Contact" was NOT folded into that rule,
  // and the reason is operational rather than technical: a blocklist hit is a
  // block, and a match against a CISA advisory is a regulated notification in
  // some sectors and a board conversation in most. Attribution changes what
  // happens next, so it keeps its own alert — renamed to say what it is for and
  // rewritten to read the advisory identifier and the actor name, which are the
  // two things a product actually writes down.
  "Nation-State Actor Infrastructure Contact": "Threat Actor Attribution Reported by Intelligence Source",
  //
  // It absorbed the ACTOR-NAME layer's one pure relay along the way — a rule
  // whose name promised tradecraft and whose pattern was a list of names, which
  // is the same job. Two rules reading bare actor names is one too many.
  "APT Threat Actor TTP Pattern Detected": "Threat Actor Attribution Reported by Intelligence Source",
  // The rest of that layer STAYS, and the difference is worth writing down.
  // Volt Typhoon Living-Off-the-Land Activity reads netsh portproxy and ntdsutil
  // ifm; APT29 Cozy Bear TTPs Detected reads SUNBURST, TEARDROP and
  // avsvmcloud.com. Those rules read what an actor DOES rather than what it is
  // called, which is a better rule than an attribution relay will ever be — the
  // opposite conclusion from the malware-family sweep one release earlier, and
  // for the opposite reason.

  // ── 2.1172.0 ─────────────────────────────────────────────────────────────
  // The malware-family layer: one rule per family name, and a shape that can
  // never keep up.
  //
  // Emotet, TrickBot, Dridex, Ursnif/Gozi, AsyncRAT, PlugX — six rules, six
  // `.*` chains, six UNTESTED, covering six names out of the hundreds in
  // circulation. A family rule is obsolete the week a new loader is named, and
  // adding one costs a whole rule rather than a token.
  //
  // They are now ONE rule with a curated list: "Named Malware Family Reported
  // by Endpoint Security", which is what the Emotet rule was renamed to.
  // Adding a family is a five-character edit. What it reads is a product NAMING
  // a family, which is the one verdict worth relaying — a hash conviction tells
  // an analyst something is bad, a family name tells them what happens next.
  "Emotet Banking Trojan Activity": "Named Malware Family Reported by Endpoint Security",
  "Dridex Banking Trojan Activity": "Named Malware Family Reported by Endpoint Security",
  "Ursnif/Gozi Banking Malware Detected": "Named Malware Family Reported by Endpoint Security",
  "AsyncRAT Remote Access Trojan": "Named Malware Family Reported by Endpoint Security",
  "TrickBot Lateral Movement Module": "Named Malware Family Reported by Endpoint Security",
  "PlugX RAT Activity": "Named Malware Family Reported by Endpoint Security",
  //
  // Four MORE, found only by running the first rewrite through the pipeline and
  // watching five rules fire on one Defender line. These were the better half of
  // the family layer — PROVEN, reading names bare rather than through `.*` — but
  // organised exactly the same way, one rule per family. The name-collision
  // audit cannot see this set against the set above: "IcedID/BokBot Banking
  // Malware" and "Emotet Banking Trojan Activity" share one filler word.
  "Emotet/TrickBot Loader Behavior": "Named Malware Family Reported by Endpoint Security",
  "IcedID/BokBot Banking Malware": "Named Malware Family Reported by Endpoint Security",
  "QakBot/QBot Malware Activity": "Named Malware Family Reported by Endpoint Security",
  "SocGholish/FakeUpdates Malware Framework": "Named Malware Family Reported by Endpoint Security",
  // Their non-name branches were kept where they belong rather than lost. The
  // loader behaviours — Word spawning regsvr32, mshta dropping a DLL to Temp,
  // base64 through Invoke-Expression — are already owned by Suspicious Child
  // Process of Document Application and the LOLBAS rule, both rewritten in
  // earlier releases. Email thread hijacking came across as a TECHNIQUE: it is
  // how QakBot spreads, and it outlives the family name.
  //
  // A rename, not a retirement, and for the same reason. "RedLine Stealer
  // Credential Exfiltration" held one branch no family rule can express and
  // nothing else in the library holds — browser credentials or a wallet
  // collected into an archive and posted to a file-drop or chat service, which
  // is what every infostealer does whatever it is called. It is now
  // "Infostealer Credential Archive Exfiltration" and its bare-name branches
  // went to the rule above.
  "RedLine Stealer Credential Exfiltration": "Infostealer Credential Archive Exfiltration",
  //
  // And one more the pipeline caught: "DLL Side-Loading Attack" was rewritten
  // and then retired in the same pass, because "DLL Search Order Hijacking" is
  // PROVEN and already held both halves — the phrase in either spelling, and
  // the observable one, a small Windows library under a user-writable path
  // where a legitimate binary finds it before System32. Two names came across.
  // Side-loading and search-order hijacking are the same technique under two
  // names, which is exactly the kind of pair a name audit cannot see.
  "DLL Side-Loading Attack": "DLL Search Order Hijacking",
  // PlugX's other half went to DLL Side-Loading Attack, which was rewritten in
  // the same pass. Side-loading is how PlugX has been delivered for fifteen
  // years, and the TECHNIQUE outlives the family name — which is the whole
  // argument for having fewer family rules and better technique rules.
  //
  // Cuba is deliberately NOT in that family list. It is a country, and a bare
  // match would fire on every travel-approval and sanctions-screening log in
  // the estate. Its one real artifact — the .cuba extension, and COLDDRAW, the
  // encryptor that writes it — went to the ransomware-extension rule, where it
  // is anchored to a file extension and safe.
  "Cuba Ransomware Indicators": "Ransomware File Extension Mass Change",
  // And a third Cobalt Strike rule, behind two PROVEN ones that between them
  // already read the named pipes, the malleable-C2 profile, the watermark and
  // the default Malleable URIs.
  "Cobalt Strike Beacon HTTP/S Communication": "Cobalt Strike Beacon Indicator",

  // ── 2.1161.0 ─────────────────────────────────────────────────────────────
  // The cloud guardrails, which is where a small business is most exposed and
  // where the library was reading the least.
  //
  // A service control policy, an Azure deny assignment and a GCP organization
  // constraint are the same idea in three dialects: the one control an account
  // administrator cannot argue with. Removing it is the move that makes every
  // later step legal. All three rules for it were `.*` chains asking a log line
  // to say "SCP bypass" — and CloudTrail, the Activity Log and Cloud Audit Logs
  // all write an API method name instead. The method names are the rules now.
  "AWS Organizations Service Control Policy Bypass": "AWS Organizations SCP Removed",
  "Azure Function App Code Injection": "Azure Function App Compromise",
  //
  // Two rules for one outcome, differing only in how the attacker got the
  // credential — which the log reporting the compromise does not know.
  "Cloud Account Credential Compromise via Phishing": "Cloud Account Hijacking via Exposed Credentials",
  //
  // And two where a prose rule sat on top of one already proven on the artifact.
  "Secrets Exposed in CI/CD Pipeline": "CI/CD Pipeline Secret Exposure",
  "Dark Web Mention of Organization": "Darkweb Mention of Company Assets",
  // That mapping was wrong in the first draft, which sent it to Corporate
  // Credentials Found on Dark Web because the credential half fitted there.
  // Running the rewrite showed "Darkweb Mention of Company Assets" firing on the
  // same forum post — critical, PROVEN, and built for exactly this: source code,
  // database dumps, customer lists, access-broker listings. Its leak-site branch
  // went nowhere on purpose: Corporate Data Posted on Ransomware Leak Site owns
  // that ground and is PROVEN too.
  //
  // A fourth critical echo of three PROVEN rules. Windows Defender Real-Time
  // Protection Disabled already held every Defender registry value it named,
  // including TamperProtection and MpCmdRun -RemoveDefinitions; Windows Defender
  // Exclusion Added held the -Exclusion cmdlets; Security Tool Disabled held the
  // service stops across every vendor. Running it put all four on one line. Its
  // one genuinely uncovered branch — an event-log channel switched OFF rather
  // than cleared — went to ETW (Event Tracing for Windows) Tampering, which was
  // written for it and had never matched it.
  "Security Tool Tampering Detected": "Security Tool Disabled",
  //
  // NOT retired, and the reason is worth keeping. "Carbon Black/CrowdStrike
  // Sensor Disabled" looks like a strict subset of "EDR Agent Tampered or
  // Uninstalled" — same vendors, same verbs — and the plan was to fold it in.
  // It reads the sensor name and the verb in EITHER order where the other rule
  // requires the command first, and an EDR console writes it the other way
  // round, with the sensor as the subject of its own log line. Folding that
  // direction in pushed the survivor to 555 characters against a 500-character
  // shape gate, which would have dropped the condition at runtime and left a
  // rule that shipped enabled and matched nothing. Two rules that co-fire are a
  // smaller problem than one rule that cannot fire, so both stay.

  // ── 2.1159.0 ─────────────────────────────────────────────────────────────
  // The ICS packs, which turned out to have two layers stacked on each other.
  //
  // The lower layer is genuinely good and mostly PROVEN: it reads the wire.
  // S7comm download-block. IEC 60870-5-104 ASDU command types. IEC 61850
  // logical nodes for a wind turbine. CBTC and ERTMS for rail. PI Data Archive
  // on 5450. That vocabulary is the plant, not a description of it.
  //
  // The upper layer was prose over the same ground, one rule per SECTOR. Water
  // treatment, nuclear, rail, wind, power grid — five ways of saying that a
  // process value was written by somebody who should not have written it. Rail,
  // wind and grid earned their keep because each speaks a protocol nobody else
  // does. Water and nuclear did not: a chlorine dose is a setpoint, and a
  // reactor protection system is a safety instrumented system.
  "PLC Program Modification Detected": "PLC Configuration Change Detected",
  "Water Treatment SCADA Anomaly": "Water Treatment Facility Attack",
  "Nuclear Facility Safety System Alert": "Safety Instrumented System Bypass",
  "Historian Server Unauthorized Data Access": "Historian Database Unauthorized Access",
  //
  // The water mapping above was wrong in the first draft, and how it was caught
  // is the point. The plan retired that rule into Process Control Setpoint
  // Changed, because a chlorine dose IS a setpoint. Running the rewrite through
  // the real pipeline showed a THIRD rule firing on the same line — "Water
  // Treatment Facility Attack", PROVEN, sector-specific, already reading the
  // chemicals by name and remote-access tools reaching an HMI, which is how
  // Oldsmar happened. The name-collision audit cannot see a pair like that: the
  // names share no word. Neither can reading one pack, because they sit in
  // different files. The same sweep found the first OPC rewrite duplicating
  // "OPC-UA Protocol Exploitation" for exactly the same reason.
  //
  // Running a draft against the library is the only pre-flight that does not
  // depend on guessing what the neighbour is called.
  //
  // Withdrawn outright, with no survivor, because there is no log line to write
  // it against. "Cyber-Physical Attack Integration Pattern" asked for a cyber
  // event and a physical event to coincide. The physical half is not in the log
  // stream — it is a pressure reading, a plume, a stopped train — and a single
  // message cannot carry a coincidence between two sources. It shipped enabled,
  // counted toward the advertised total, and could never have fired. The honest
  // form of this is a correlation across sources, and the library does not have
  // that mechanism today; a rule that pretends otherwise is worse than a gap,
  // because a gap is at least visible.
  "Cyber-Physical Attack Integration Pattern": null,
  //
  // And one outside the ICS packs, from the same sweep.
  "Ransomware Group Leak Site Activity": "Corporate Data Posted on Ransomware Leak Site",

  // ── 2.1148.0 ─────────────────────────────────────────────────────────────
  // The Windows attack chain, where the duplicates cluster hardest, because
  // every pack was written by somebody who knew this ground and each of them
  // covered it again.
  //
  // Four rules for ONE lineage: a document application spawning a shell. Three
  // were `.*` chains, all four were UNTESTED, and the technique they describe is
  // the single most reliable sign that a macro or an exploited reader just ran
  // attacker code. The survivor is the critical one and it now owns the lineage
  // outright.
  "EDR Suspicious Parent-Child Process Relationship": "Suspicious Child Process of Document Application",
  "Parent-Child Process Anomaly Hunt": "Suspicious Child Process of Document Application",
  // Browser-spawned shells were the one branch of the EDR rule with nowhere
  // obvious to go. They already have a home in Browser Zero-Day Exploitation
  // Attempt, which is PROVEN and requires an explicit parent marker rather than
  // the retired rule's `chrome .* cmd.exe` -- the stricter form is the better
  // one, so nothing was folded forward.
  //
  // The rest are pairs where one name was UNTESTED prose and the other was
  // already proven on the real artifact -- a GUID, a tool name, an event ID.
  "Pass-the-Ticket / Overpass-the-Hash": "Pass-the-Ticket / Kerberos Ticket Anomaly",
  "SMB Relay Attack Detected": "NTLM Relay Attack Detected",
  "Domain Controller Replication Anomaly": "Active Directory Replication to Non-DC",
  "Sensitive File Access by Terminated Employee Account": "Terminated Employee Account Activity",
  "Logon Scripts via Group Policy": "Persistence via Netlogon Script",
  // A rename rather than a retirement, but the mapping is needed either way so
  // a seeded row follows the name. "Child Process Spawned from Unusual Parent"
  // described a SHAPE, and a rule named for a shape is one nobody can triage --
  // unusual to whom, compared with what. Its document half moved to the rule
  // above; what remains is a web or application server spawning a command
  // interpreter, which is web-shell EXECUTION. The library had five rules for a
  // web shell reaching disk and none for one running.
  "Child Process Spawned from Unusual Parent": "Web or Application Server Spawned a Shell",

  // ── 2.1144.0 ─────────────────────────────────────────────────────────────
  // The AI cluster, which had quietly grown two generations of itself.
  //
  // The second generation is good: source-gated to ai-platform, mapped to MITRE
  // ATLAS and the OWASP LLM Top 10, and matching what an AI gateway actually
  // writes down -- an operation, a token count, an HTTP status, the prompt text.
  // Model Extraction — Sustained High-Volume Querying and AI Denial-of-Wallet
  // are both PROVEN and both count real events.
  //
  // The first generation was nine prose chains. Every one of them asked a log
  // line to announce its own conclusion -- "ai .* model .* theft", "LLM .* API
  // .* excessive .* request", "shadow .* AI .* model .* deploy" -- and every one
  // of them was UNTESTED, which is the ledger saying no scenario has ever made
  // one fire. They were not weaker versions of the second generation. They were
  // descriptions of it.
  //
  // Eight retire into rules built for the job. The ninth had one branch with
  // real telemetry behind it and nothing else in the library covering it, so it
  // was renamed to what it detects and rewritten around that branch: model
  // weights are files, they leave over HTTP or object storage, and .safetensors
  // is not a string that turns up by accident.
  "AI Model Data Extraction Attempt": "Training Data Exfiltration via LLM",
  "AI Model Data Exfiltration Attempt": "AI Model Weight or Artifact Exfiltration",
  "Model Inversion Attack Attempt": "Adversarial Example Attack Against ML Classifier",
  "Adversarial Input Attack on ML Model": "Adversarial Example Attack Against ML Classifier",
  "AI Model Inference API Abuse": "Model Extraction — Sustained High-Volume Querying",
  "Model Extraction Attack on AI API": "Model Extraction — Sustained High-Volume Querying",
  "LLM API Key Abuse - Excessive Token Usage": "AI Denial-of-Wallet — Token Consumption Spike",
  "AI Safety Filter Bypass Attempt": "LLM Prompt Injection Attack",
  "Adversarial AI Prompt Injection in Business Application": "LLM Prompt Injection Attack",
  //
  // Five more from the same sweep, each a second name for a technique the
  // library already detected once. The safety-instrumented-system pair is the
  // one worth naming: three rules across three packs for TRITON, which is the
  // malware that reprogrammed a Triconex safety controller at a petrochemical
  // plant. Three alerts for that event is three chances to argue about which
  // one is real while the process runs unprotected.
  "Data Exfiltration via Paste Site": "Paste Site Data Upload",
  // Found by running the rewrite through the pipeline, not by the name audit --
  // the pre-flight was run against "Mass Assignment Exploitation", which does
  // not exist, so it reported no neighbour and the rewrite went ahead. Two rules
  // then fired on the same request body, one suffix apart. The PROVEN one keeps
  // the name and takes the two things its twin knew: the framework's own
  // rejection line, and form-encoded bodies.
  "Mass Assignment Vulnerability Exploited": "Mass Assignment Vulnerability Exploitation",
  "Safety Instrumented System (SIS) Attack": "Safety Instrumented System Bypass",
  "Satellite Ground Station Unauthorized Access": "Satellite Ground Station Unauthorized Command",
  "IPv6 Tunneling for IPv4 Bypass": "IPv6 Tunneling over IPv4",
  "ML Model Poisoning Attack": "ML Model Training Data Poisoning",

  // ── 2.1142.0 ─────────────────────────────────────────────────────────────
  // Eighteen retirements, the largest single sweep in this sequence, and every
  // one of them a rule the library already had under another name. Four
  // survivors were given what their duplicates knew first.
  //
  // Slowloris, THREE rules. Rogue access points, THREE. IDOR, THREE — because
  // OWASP renamed the technique BOLA for the API Top 10 and the library grew a
  // rule for each name plus one more. Kubernetes anonymous access, THREE.
  "Slowloris/Slow HTTP Attack": "Slowloris / Slow HTTP DoS Attack",
  "Application Layer Denial of Service - Slowloris": "Slowloris / Slow HTTP DoS Attack",
  "Evil Twin WiFi Access Point Detected": "Rogue Wireless Access Point Detected",
  "Rogue Access Point - Evil Twin Attack": "Rogue Wireless Access Point Detected",
  "Insecure Direct Object Reference Exploitation": "Insecure Direct Object Reference (IDOR) Attack",
  "Broken Object Level Authorization (BOLA) Attack": "Insecure Direct Object Reference (IDOR) Attack",
  "Kubernetes API Server Anonymous Authentication": "Kubernetes API Server Anonymous Access",
  //
  // Pairs where one side was PROVEN and bounded and the other described it.
  "OSPF Route Injection Attack": "OSPF/EIGRP Route Injection",
  "Cloud Security Group Allows All Traffic": "Security Group Rule Allows All Traffic",
  "GCP Service Account Key Exported": "GCP Service Account Key Exfiltration",
  "SIM Swapping Attack": "SIM Swapping Attack Indicator",
  "VoIP Toll Fraud Detected": "VoIP PBX Toll Fraud Detected",
  // NOT retired, and worth the space. "Azure Suspicious OAuth Application
  // Consent" was in this list for about an hour, judged a strict subset of
  // "Azure AD OAuth Application Consent Granted" on its message regex. Its
  // FIRST condition is a field gate on category "AuditLogs" — the outcome of a
  // real fix about which Azure field actually carries AAD audit events — and
  // invariant 579 pins that by name. It went red, and the retirement was
  // reversed. Comparing message regexes is not comparing rules when one of them
  // gates on a field.
  // Marked POLICY — it fired on routine administration, because `psexec.*remote
  // .*exec` is what a legitimate PsExec run looks like too. The survivor is
  // PROVEN and reads the tool names.
  "PsExec Remote Execution Detected": "PsExec / Remote Execution Tool",
  // Also POLICY, and now a third copy: `sudo|su|pkexec|doas` next to a failure
  // is what the two rules rewritten in 2.1141.0 read, more precisely. Its one
  // unique token, doas, went into the survivor first.
  "Privilege Escalation - sudo/su Abuse": "Sudo Privilege Escalation Attempt",
  //
  // Three absorbed rather than merely dropped, because each knew something.
  //
  // Medical devices: the survivor reads protocols — DICOM, HL7, MLLP, the ports.
  // This one named DEVICE CLASSES, and an infusion pump that speaks neither
  // protocol was invisible to the survivor until those went in.
  "Medical Device Network Attack": "Medical Device Network Communication Anomaly",
  // SS7: both were PROVEN and read the same MAP operations. Three things were
  // only on the retired side — SRI-SM (the SMS-routing query an interception
  // starts with), SendIdentification, RestoreData — plus Diameter, the protocol
  // that replaces SS7 on 4G and carries the same attacks.
  "SS7 Protocol Attack Indicators": "SS7 Protocol Attack Detected",
  // Kubernetes pod security: PSP was REMOVED in 1.25 and replaced by Pod
  // Security Admission, so an estate has one mechanism or the other and a rule
  // for each guarantees one of them is always dead. The survivor now reads both
  // — the policy object deleted or the plugin disabled, and the PSA namespace
  // label set back to `privileged`, which turns enforcement off without
  // deleting anything.
  "Kubernetes Pod Security Admission Controller Bypass": "Pod Security Policy Disabled in Kubernetes",
  // ── 2.1141.0 ─────────────────────────────────────────────────────────────
  // Five retirements, eight rewrites, and the pre-flight run for EVERY survivor
  // before a pattern was written — which is the whole change from last release,
  // where three rewrites duplicated existing rules because it was skipped for
  // them. It paid immediately: `rules:names --rule` surfaced "Just-in-Time
  // Privileged Access Abuse" and "Legal Case Management System Unauthorized
  // Access", neither of which appears in the 0.60 sweep, and both changed what
  // this batch did. The legal rule is PROVEN and works because it names PRODUCTS
  // — Clio, iManage, NetDocuments — which is exactly the fix the lab and student
  // rules needed and the reason they were rewritten rather than retired.
  //
  // HPP twice, at two severities, describing two CONSEQUENCES of one input. A
  // duplicated query parameter is the whole technique and the log line is
  // identical whether it lands on the auth check or the WAF, so there is one
  // detection here and it needed a backreference to express — no list of
  // literals can say "the same parameter name, twice".
  "WAF Bypass via HTTP Parameter Pollution": "Authentication Bypass via HTTP Parameter Pollution",
  // Mass assignment twice, the second with "REST API" in front of it. Both read
  // `mass.*assignment.*exploit`, which is the name of the vulnerability class
  // rather than anything a request contains.
  "REST API Mass Assignment Vulnerability Exploitation": "Mass Assignment Vulnerability Exploitation",
  // The same rule with a vendor in front of it: `cloudflare.*bypass.*encoding`
  // against `WAF.*bypass.*unicode`. The survivor now reads the encodings
  // themselves — %c0%ae, %252e, %u002e, %ef%bc — which is what a bypass looks
  // like on the wire regardless of whose WAF is in front of it.
  "Cloud WAF Bypass via Encoding": "WAF Bypass via Unicode Encoding",
  // A strict subset. The survivor is PROVEN and already lists MMC20.Application,
  // ShellWindows, ShellBrowserWindow, dcomexec and the Excel and Outlook COM
  // objects; this described them.
  "DCOM-Based Lateral Movement via ShellBrowserWindow": "DCOM Lateral Movement Detected",
  // Both prose, and the split between them was wrong anyway. Activating a PIM
  // role is what PIM is FOR and happens hundreds of times a week, so counting
  // activations belongs to "Just-in-Time Privileged Access Abuse" at a threshold
  // of fifty. What makes a single event a finding is the POLICY being weakened —
  // approval, MFA or justification turned off — and that is now the survivor's
  // scope.
  "Privileged Identity Management (PIM) Activation Anomaly": "Privileged Identity Management Alert",
  // Found by its own scenario, and the fourth time in this sequence a rewrite
  // has duplicated a rule already present. The pre-flight DID list it — the
  // failure was reading only the first four rows of the output. "FERPA Student
  // Education Record Access Violation" scores 0.25 against this name and sits
  // further down; it already reads PowerSchool, Ellucian, Infinite Campus and
  // Skyward next to a transcript or gradebook. Jenzabar, Workday Student and
  // Campus Nexus went into it first — three vendors is what the rewrite was
  // worth, and the rest of it was already there.
  "Student Information System Unauthorized Access": "FERPA Student Education Record Access Violation",
  // ── 2.1138.0 ─────────────────────────────────────────────────────────────
  // Ten retirements, seven rewrites, two folds and — a first for this sequence
  // — one RENAME. The rename is the interesting entry, because it is a defect
  // class the audits could not see: a rule whose name describes a technique it
  // does not detect. "Email Thread Hijacking for Collection" counted many
  // distinct messages read by one user, which is COLLECTION and not hijacking;
  // the actual thread-hijacking rule sits beside it and is PROVEN. Renaming it
  // through this map keeps a seeded database's row rather than orphaning it.
  "Email Thread Hijacking for Collection": "Mailbox Collection via Bulk Message Access",
  //
  // The Kubernetes anonymous-access pair looked like a legitimate tier — five
  // attempts at high, one successful privileged call at critical — and is not.
  // The survivor carries a not_regex for /healthz, /livez and /readyz; this one
  // did not, so its counter was fed by every health probe an unauthenticated
  // load balancer makes, which is a lot of them. A tier whose lower rung counts
  // liveness checks is not a tier.
  "Kubernetes API Server Anonymous Access Attempt": "Kubernetes API Server Anonymous Access",
  // Both prose. The survivor was rewritten on the switch facility codes
  // (%DOT1X, %AUTHMGR, %MAB) and on what a bypass actually looks like in the
  // configuration: the port falling into a guest or auth-fail VLAN, or MAC
  // Authentication Bypass admitting a device that never spoke EAP.
  "802.1X Authentication Bypass Attempt": "IEEE 802.1X Authentication Bypass",
  // The survivor's old pattern tried an allow-list and got it backwards:
  // `pull.*from.*registry(?!.*ecr|.*gcr)` puts the lookahead after an unbounded
  // gap, where almost any line satisfies it, so the exclusion never excluded
  // anything. It now sits on the registry host itself, which is the only place
  // the answer lives.
  "Container Image Pulled from Untrusted Registry": "Container Image from Untrusted Registry",
  // The survivor already reads the svc_/sa_ prefix beside logon type 2, 10 or
  // 11. This described that.
  "Service Account Used for Interactive Login": "Service Account Interactive Login",
  // The survivor is PROVEN and reads etcdctl with --insecure or a /registry
  // path, and port 2379 beside an unauthenticated verdict. Every branch of this
  // one was inside it.
  "Kubernetes etcd Direct Access": "Kubernetes etcd Unauthorized Access",
  // Both were prose about /tmp; the survivor was rewritten on the auditd record
  // itself, because a syscall line writes exe="/tmp/..." and never writes the
  // word "execute" next to it.
  "Linux - Suspicious /tmp Execution": "Linux /tmp Directory Execution",
  // The same rule with a different noun. The survivor now reads systemd's own
  // Stopped and "Main process exited" lines and Windows event 7036 naming the
  // agent, rather than a sentence about log shipping.
  "Audit Log Forwarding Stopped": "Log Forwarding Agent Stopped",
  // Matched event 4698 BARE — every scheduled task any administrator or
  // installer ever creates. The survivor gained a 4698 branch that requires the
  // task content to name a shell, a world-writable path or a URL, which is the
  // test it already applied to the schtasks form.
  "Windows Scheduled Task Created for Persistence": "Suspicious Scheduled Task Created",
  //
  // ── Three retirements the SCENARIOS found, not the audits ────────────────
  //
  // Worth recording as a method note rather than three separate entries. Each
  // of these was a rule this release had just REWRITTEN, and in each case the
  // rewrite turned out to duplicate something already in the library. The tell
  // was available beforehand — `rules:names --rule "<name>"` lists a rule's
  // nearest neighbours at any score — and the pre-flight was run for six of the
  // seven rewrites and skipped for these. It is the third release in a row that
  // has cost a retraction, and the fix is not a better audit: it is running the
  // one that exists, every time, before writing a pattern.
  //
  // DHCP had FOUR rules. "DHCP Starvation Attack" counts DISCOVERs per unique
  // MAC and "DHCP Pool Exhausted" reads the server saying so — the correct
  // count-versus-verdict split, already in place. Rescoping this one to
  // starvation made it a third. Its Cisco facility codes (%DHCPD-4-POOL_
  // EXHAUSTED, %DHCP_SNOOPING-4-RATE_LIMIT) went into those two first.
  "DHCP Starvation or Rogue DHCP Server": "DHCP Starvation Attack",
  // "Execution from Temporary Directory" is PROVEN and reads exe=/tmp/ and
  // comm on the auditd record. The rewrite here landed on the same evidence.
  // /dev/shm and the chmod +x that precedes execution were the only two things
  // it added, and both went into the survivor.
  "Linux /tmp Directory Execution": "Execution from Temporary Directory",
  // A fourth scheduled-task rule, matching 4698 next to the words "scheduled
  // task" — which is the text of event 4698. The survivor's new 4698 branch
  // requires the task CONTENT to name a shell or a world-writable path.
  "Windows EventID 4698 Scheduled Task Created": "Suspicious Scheduled Task Created",
  //
  // Two smart-contract duplicates against a PROVEN rule, absorbed rather than
  // dropped: between them they named integer overflow and the two primitives
  // that actually drain a wallet — setApprovalForAll, which is the approval an
  // NFT phishing site asks for, and a replayed permit signature, which is how
  // an approval granted once gets used again. "NFT Marketplace" was also
  // product-flavoured: a chain log does not say which marketplace it came from.
  "Smart Contract Exploit Attempt": "Web3/Blockchain Smart Contract Exploit",
  "NFT Marketplace Smart Contract Exploit": "Web3/Blockchain Smart Contract Exploit",
  // ── 2.1135.0 ─────────────────────────────────────────────────────────────
  // Sixteen retirements against seven rewrites, the widest ratio so far, and
  // the high tier is still not clean. A pattern in the NAMES is now obvious
  // enough to record: the library kept ending up with a rule for the thing and
  // a rule for the thing plus "Detected", written by different hands and never
  // reconciled. Six of the pairs below differ by exactly one filler word.
  //
  //     DNS Rebinding Attack            / DNS Rebinding Attack Detected
  //     Hardware Keylogger Detected     / Hardware Keylogger Detection
  //     Screen Capture Tool Executed    / Screen Capture Tool Execution
  //     Kubernetes Network Policy Bypass/ ... Bypassed
  //     Tor Exit Node Communication     / TOR Exit Node Connection Detected
  //     SMB Lateral Movement with Admin Shares / SMB Lateral Movement Detected
  //
  // In every one the bounded rule survives and the prose one goes. Where the
  // dead rule named something real the survivor lacked, that went in first.
  //
  // Empire: the retired rule was prose, but it named the whole PowerSploit
  // toolkit — Invoke-Mimikatz, Get-GPPPassword, PowerView, Invoke-Shellcode —
  // which the survivor did not read at all. Empire ships PowerSploit, so those
  // belong beside the C2 URIs rather than in a second rule firing on the same
  // intrusion.
  "Empire/PowerSploit Post-Exploitation": "Empire PowerShell Post-Exploitation",
  // Three RDP-lateral rules, two of them the same threshold detection with a
  // different groupBy. The survivor counts source-to-destination pairs; the
  // third was prose, and the two things in it worth keeping — SharpRDP and
  // Invoke-RDP — are remote-execution TOOLS, so they went to the tooling rule
  // where psexec and wmiexec already live. A tool name has nothing to count.
  "Unauthorized RDP Lateral Movement": "RDP Lateral Movement - New Host",
  "Remote Desktop Protocol Lateral Movement": "RDP Lateral Movement - New Host",
  // Three bulletproof-hosting rules for one idea. The survivor reads the
  // ENRICHMENT — an as_owner or threat-class field a feed already labelled —
  // because a bulletproof host's ASN registration changes faster than a release
  // cycle and a hardcoded list is stale detection dressed as precision.
  "Connection to Bulletproof Hosting Provider": "Outbound Connection to Bulletproof Hosting",
  "Bulletproof Hosting Provider Communication": "Outbound Connection to Bulletproof Hosting",
  // The survivor is PROVEN and reads STOR/RETR next to a nine-digit byte count.
  // This was `FTP.*upload.*external` at a threshold of five.
  "Exfiltration via FTP to External Server": "FTP Exfiltration to Unknown Server",
  // The survivor is PROVEN on RA-Guard violations, ICMPv6 type 134 and THC-IPv6.
  "IPv6 Router Advertisement Spoofing": "IPv6 Rogue Router Advertisement",
  // The survivor is PROVEN and reads the path a system binary is running FROM —
  // svchost.exe out of AppData is the finding. This one described that.
  "Masquerading as System Binary": "Process Masquerading as System Process",
  // The survivor is PROVEN on hooks.slack.com and the Discord/Telegram/Teams
  // webhook hosts next to a byte count or a scripting user-agent.
  "Exfiltration via Slack Webhook": "Slack / Teams Data Exfiltration via Webhook",
  // The survivor is PROVEN on ports 9001/9050/9150 and torproject.org.
  "TOR Exit Node Connection Detected": "Tor Exit Node Communication",
  // The survivor is PROVEN and lists the tools: psexec, smbexec, wmiexec,
  // crackmapexec, atexec. This read `DPT=445.*lateral`.
  "SMB Lateral Movement Detected": "SMB Lateral Movement with Admin Shares",
  // One-filler-word pairs, survivor rewritten in each case.
  "Exfiltration via Cloud Sync Clients": "Exfiltration via Cloud Sync Tool",
  "Kubernetes Network Policy Bypassed": "Kubernetes Network Policy Bypass",
  "Screen Capture Tool Execution": "Screen Capture Tool Executed",
  "DNS Rebinding Attack Detected": "DNS Rebinding Attack",
  "Hardware Keylogger Detection": "Hardware Keylogger Detected",
  // ── 2.1128.0 ─────────────────────────────────────────────────────────────
  // The sweep moved off the critical tier and into HIGH, where the duplicate
  // density turned out to be worse, and where a second class shows up that the
  // critical tier mostly did not: rules for a technique that ANOTHER rule
  // already detects under a different name for the same behaviour. Credential
  // stuffing is the example worth stating, below.
  //
  // Registry Run keys, THREE rules. The survivor is PROVEN, reads event 4657
  // and every spelling of a registry write next to CurrentVersion\Run, and
  // carries a not_regex so `reg query` does not read as persistence. The other
  // two described it.
  "Registry Persistence via Run Key Modification": "Windows Registry Run Key Persistence",
  "Windows Run Key Persistence Added": "Windows Registry Run Key Persistence",
  // Two GraphQL rules whose names are IDENTICAL once filler words are dropped
  // — the name audit scored them 1.00, the highest pair in the library. The
  // survivor reads `__schema {`, IntrospectionQuery and `__type(name`; this one
  // read `__schema.*query`. Its two non-introspection ideas, depth-limit and
  // batching abuse, were prose-only and never matched: GraphQL DoS is a real
  // technique with no rule of its own, which is a lead recorded here rather
  // than a token lost.
  "GraphQL Introspection and Abuse": "GraphQL Introspection Abuse",
  // A strict subset at a lower threshold. `nltest.*domain.*trust` matches the
  // same line as the survivor's `nltest.*/domain_trusts`, and enumeration is by
  // nature repeated, which is why the survivor counts three from one source
  // rather than paging on the first.
  "Active Directory Trust Relationship Enumeration": "Active Directory Forest Trust Enumeration",
  // Absorbed rather than merely dropped: this named a malicious LAYER, an
  // injected environment variable and an unauthorised trigger, none of which the
  // survivor read. PublishLayerVersion, a foreign layer ARN, and the two Lambda
  // runtime hooks (AWS_LAMBDA_EXEC_WRAPPER, LD_PRELOAD) went into it first.
  "AWS Lambda Function Code Injection": "AWS Lambda Function Code Modification",
  // DoH twice. The survivor is PROVEN and reads the resolver hostnames and
  // /dns-query next to a scripting user-agent; this one read
  // `DNS.*over.*HTTPS.*bypass`. Its distinct idea — DoH used to evade corporate
  // filtering, a policy question rather than a threat one — was never detectable
  // from the prose it was written in, and is recorded here as a gap.
  "DNS-over-HTTPS (DoH) Abuse": "DoH (DNS over HTTPS) C2 Tunneling",
  //
  // ── The credential-stuffing cluster: five rules for password spraying ─────
  //
  // Spray and stuffing are indistinguishable in an authentication log. Both
  // look like many distinct usernames failing from one source, and "Password
  // Spray - Failed Logins to Multiple Accounts" already counts exactly that —
  // PROVEN, critical, threshold 10 grouped by source IP with uniqueField user.
  // Four rules were describing that same event and reaching it through prose:
  //
  //   credential.*stuff.*internal.*app      login.*fail.*many.*different.*user
  //   streaming.*platform.*credential.*stuff    API.*auth.*failure.*mass
  //
  // "Streaming Platform Credential Stuffing" is also SECTOR-FLAVOURED, the class
  // named in the 2.1118.0 entry below: a log line does not say which industry it
  // came from.
  //
  // What actually separates stuffing from spraying is that the password was
  // already known to be breached — so "Credential Stuffing List Match" survives
  // and was rewritten on the systems that say so (Entra's leakedCredentials,
  // Okta Breached Credential Protection, Auth0 pwd_leak, an HIBP lookup).
  "Credential Stuffing Against Internal Application": "Password Spray - Failed Logins to Multiple Accounts",
  "Credential Stuffing Against Web Application": "Password Spray - Failed Logins to Multiple Accounts",
  "Streaming Platform Credential Stuffing": "Password Spray - Failed Logins to Multiple Accounts",
  "Mass API Enumeration with Credential Stuffing": "Password Spray - Failed Logins to Multiple Accounts",
  "VPN Credential Stuffing Attack": "VPN Brute Force",
  //
  // ── Azure managed identity: four rules, two survivors ────────────────────
  //
  // "Cloud Instance Metadata Service (IMDS) Abuse" is PROVEN and owns
  // 169.254.169.254 beside a fetch tool. "Azure Managed Identity Token Theft"
  // survives scoped to what that rule does NOT read: Azure's identity endpoints
  // and the App Service MSI environment pairs. These two were prose for the same
  // thing, one of them cross-cloud but adding nothing the IMDS rule lacked.
  "Azure Managed Identity Credential Theft": "Azure Managed Identity Token Theft",
  "Cloud Workload Identity Token Theft": "Cloud Instance Metadata Service (IMDS) Abuse",
  // WITHDRAWN, and the reason is a limit rather than a duplicate. The detection
  // it wanted is real and good: a managed-identity token used from an IP that is
  // not Azure's. It cannot be written here, because deciding "not Azure's" needs
  // an IP-range lookup against a published service-tag list, and a correlation
  // condition is a regex over a message. `Managed.*Identity.*external.*IP` was
  // never going to do it. Left as a recorded gap for an enrichment that can hold
  // a range list, not replaced with another rule that also cannot.
  "Azure Managed Identity Used from External Network": null,
  // ── 2.1124.0 ─────────────────────────────────────────────────────────────
  // The cluster sweep continued into the vendor and malware-family space, and
  // the same rule held: in every pair below one copy was bounded and the other
  // described it. Where the dead copy named something the survivor lacked, the
  // names were folded in first -- retiring a rule must not lose a token.
  //
  // Sandworm, THREE times. "Sandworm/BlackEnergy Activity Detected" is PROVEN
  // and already lists the 2015-2018 material. Neither of these two contributed
  // a working branch, but between them they named WhisperGate, HermeticWiper,
  // CaddyWiper, Industroyer2 and AcidRain -- the group's 2022 Ukraine campaign,
  // and its most recent work. Those were added to the survivor before these
  // were removed.
  "Sandworm Destructive Attack Indicator": "Sandworm/BlackEnergy Activity Detected",
  "Sandworm Ukraine Destructive Malware": "Sandworm/BlackEnergy Activity Detected",
  // SentinelOne twice. The survivor keeps the broader name and was rewritten on
  // S1's own field names; this one waited for a collector to write the sentence
  // "SentinelOne detected malicious activity", which no S1 integration emits.
  "SentinelOne Malicious Activity Detected": "SentinelOne Threat Detection",
  // Two memory-resident rules, both prose, against a PROVEN rule that reads the
  // API calls themselves -- CreateRemoteThread, NtMapViewOfSection,
  // SetWindowsHookEx. "process hollowing" and "in-memory shellcode", the only
  // ideas these two added, are owned by "Process Hollowing Detected" and "Heap
  // Spray Shellcode Pattern Detected", both of which are alive.
  "Memory-Resident Malware Indicator": "Fileless Malware - Process Injection",
  "Memory Resident Malware - No File on Disk": "Fileless Malware - Process Injection",
  // Executed vs Execution: two rules whose names differ by a suffix. One lists
  // the tools (volatility, winpmem, DumpIt, avml, LiME); the other describes
  // them. A strict subset with a near-identical name is the easiest duplicate
  // class to find and, until the name audit existed, the one that survived
  // longest.
  "Memory Forensics Tool Execution": "Memory Forensics Tool Executed",
  // Three LSASS rules. The survivor is PROVEN and reads granted-access masks,
  // MiniDumpWriteDump, comsvcs, procdump, nanodump and PROCESS_VM_READ. This
  // one's every branch was already inside it.
  //
  // Note what was NOT retired: "LLM Prompt Injection Attack" and "LLM Prompt
  // Injection Attempt" look like the same duplicate class and are not. Both are
  // PROVEN, and they differ by threshold and severity -- one alert per attempt
  // at medium, three in a window at high. Similar names are a lead, never the
  // finding.
  "LSASS Memory Read Attempt": "LSASS Process Memory Accessed",
  // The SAME mistake as the kernel rule one release earlier, and the reason
  // tools/rule-name-collision-audit.mjs grew a --rule mode this release. This
  // was rewritten on IFEO Debugger values and a cmd.exe copied over sethc.exe,
  // and "Accessibility Feature Hijacking (Sticky Keys)" was already doing it --
  // PROVEN, reading the same artefacts, and carrying a not_regex for winsxs and
  // TrustedInstaller that the rewrite did not have, so the survivor is strictly
  // better. Both pairs scored BELOW the sweep's 0.60 floor (0.29 here, 0.33 for
  // the kernel pair) and so could never appear in the library-wide listing. The
  // per-rule pre-flight has no floor, which is the point of it.
  "Windows Accessibility Feature Backdoor": "Accessibility Feature Hijacking (Sticky Keys)",
  // WITHDRAWN: the union of four vendor rules, and redundant with all of them by
  // construction. It matched a product name AND a high-confidence verdict, which
  // is exactly what the four per-vendor rules now do with each vendor's real
  // field names -- so every event this could catch raises a better-named alert
  // already, and keeping it would put two rows on the queue for one detection.
  // The per-vendor split is worth having: an analyst wants to know WHICH sensor
  // spoke, because the answer decides where the response happens.
  "EDR High-Confidence Malware Detection": null,
  // ── 2.1122.0 ─────────────────────────────────────────────────────────────
  // A CLUSTER release. Every retirement below is a third or fourth copy of a
  // detection the library already had, and in each cluster the copies that
  // survived were the bounded ones while the copies retired were prose chains
  // that had never matched anything. The pattern is worth stating once: when a
  // technique is popular enough to be written up four times, four different
  // authors reach for four different English descriptions of it and none of
  // them reach for the log line. Bounded rules collide and get noticed;
  // prose-chain duplicates sit quietly because nothing they do is visible.
  //
  // Redis: FOUR rules for one technique — an open Redis turned into code
  // execution through CONFIG SET dir. All four were dead. Two survive with a
  // real split: "Redis Unauthenticated Remote Code Execution" reads the
  // commands that achieve execution, "Redis/Memcached Unauthorized Exposure"
  // reads Redis reporting its own exposure. These two were the redundant ones.
  "Redis Unauthorized Access and RCE": "Redis Unauthenticated Remote Code Execution",
  "Redis Unauthorized Command Execution": "Redis Unauthenticated Remote Code Execution",
  // GCP object storage: three rules, and two of them already read
  // storage.buckets.setIamPolicy next to allUsers — one of those is PROVEN.
  // This was the third, describing the same grant in prose.
  "GCS Bucket Public Access Granted": "GCP Storage Bucket Public Access Enabled",
  // Azure object storage: same shape, same count. Two bounded survivors read
  // SetContainerACL and x-ms-blob-public-access; this one read adjectives.
  "Azure Blob Storage Made Publicly Accessible": "Azure Storage Container Made Public",
  // Healthcare: the library had two PROVEN threshold rules counting per-user
  // record access, and this was a third with a threshold of 50 whose condition
  // could never match, so the counter never saw an event. Retiring it loses
  // nothing. Note the sibling "Healthcare PHI Data Exfiltration" was NOT
  // retired — it was rescoped to the single bulk-export line (FHIR $export, an
  // Epic Clarity extract) that a per-event threshold rule structurally cannot
  // see, which is a real gap rather than a fourth copy.
  "EHR System Unauthorized Bulk Export": "EHR System Unauthorized Access - PHI Records",
  // MuddyWater twice, and after an earlier session gave both the same bounded
  // tokens (powerstats, screenconnect.clientservice) they had become literal
  // co-fires. The survivor keeps the accurate name: the tooling this detects is
  // post-compromise RMM abuse, not the spear-phishing mail that delivered it.
  "MuddyWater Spear Phishing Campaign": "Iranian APT MuddyWater Activity",
  // The package-registry space holds seven rules; two of them are PROVEN and
  // bounded on postinstall scripts and on private-name resolution against a
  // public registry. This was an eighth, and its branches were the names of the
  // other seven strung together with .* — "dependency.*confusion.*attack" is
  // the description of a rule, not the content of a log line.
  "Malicious Package Installation Detected": "Dependency Confusion Attack",
  // Found the way these are supposed to be found, and late: the batch that
  // retired the seven above REWROTE this one first, on PwnKit's auth.log line
  // and the GLIBC_TUNABLES execve, and only the multiplicity check afterwards
  // showed "Linux Kernel Exploit Detected" sitting next to it -- PROVEN,
  // bounded, and already holding half the same branches. The neighbourhood was
  // checked by name for six other rewrites in this batch and not for this one.
  // The rewrite was not wasted: the two raw-evidence branches were measured
  // missing from the survivor and folded into it, which is the merge direction
  // that keeps coverage. But it should have been one rule from the start.
  "Kernel Exploit for Local Privilege Escalation": "Linux Kernel Exploit Detected",
  // WITHDRAWN, not merged: a pure severity relay. "CEF.*severity.*10" and
  // "ArcSight.*critical" say a product called something critical, which every
  // vendor rule in the library already reports with the detail of WHAT. The
  // name compounds it — "Critical Security Event" on an analyst's queue
  // conveys nothing they can act on. There is no successor because there is
  // nothing here to succeed.
  "Critical Security Event": null,
  // ── 2.1120.0 ─────────────────────────────────────────────────────────────
  // A strict duplicate of a rule rewritten three releases ago, which carries the
  // directory role GUID and so survives a display-name change.
  "Azure AD Global Administrator Addition": "Azure Global Administrator Role Assigned",
  // Two prose chains for one thing: a threat-intel platform reporting a hash hit.
  // The survivor stays distinct from "Known Malware Hash Executed", which reads an
  // EDR's verdict on a file that RAN — a different sensor and a different
  // confidence, so a responder wants to know which one spoke.
  "STIX/TAXII Indicator Match - File Hash": "Hash Match Against Known Malware Samples",
  // ── 2.1118.0 ─────────────────────────────────────────────────────────────
  // A strict-weaker duplicate of a rule rewritten one release earlier. Every
  // alternative it held is a subset of that rule's first branch.
  "HIPAA PHI Transmitted Without Encryption": "Unencrypted PHI Transmission",
  // A SECTOR-FLAVOURED duplicate, which is a class worth naming. This rule
  // differed from "IT-to-OT Network Lateral Movement" only by the word "energy",
  // and a log line does not say which industry it came from — the sector is
  // context a human supplies, never a token a rule can read. Verticalised copies
  // of a generic rule fire together forever or, as here, never fire at all.
  //
  // "Wind Farm SCADA Unauthorized Access" was NOT retired for the same reason:
  // wind has an actual protocol standard, IEC 61400-25, whose logical nodes
  // (WTUR, WROT, WNAC) do appear in the data. That rule was given those instead.
  "Energy SCADA HMI Lateral Movement": "IT-to-OT Network Lateral Movement",
  // ── 2.1114.0 ─────────────────────────────────────────────────────────────
  // Four duplicates. Three were found by their NAMES and one by the evidence
  // audit, which is the split the two tools keep producing: all eight rules here
  // were prose chains, and a prose chain's tokens are description words rather
  // than evidence, so the evidence audit sees most of them only when the authors
  // happened to reach for the same nouns.
  "POS Malware RAM Scraping": "Point-of-Sale RAM Scraping",
  "Multi-Cloud Privilege Escalation Chain": "Cross-Cloud Lateral Movement",
  "Industrial Network Purdue Model Violation": "IT-to-OT Network Lateral Movement",
  // This one the evidence audit did catch, at 0.56 overlap and 0.75 containment,
  // on magecart / skim / inject / script / payment / form.
  "Credit Card Data Skimming Detected": "E-Commerce Cart Data Skimming (Magecart)",
  // A fifth, found only after the rewrite made it fire: two Havoc rules in two
  // packs. Neither the name audit nor the evidence audit paired them beforehand,
  // because while both were prose chains there was nothing to pair.
  "Havoc C2 Framework Activity": "Havoc C2 Framework Demon Agent",
  // ── 2.1111.0 ─────────────────────────────────────────────────────────────
  // Three duplicates and one rename. Two of the three were found by the NAME
  // audit rather than the evidence audit, and that is worth recording: both
  // members of each pair were prose chains, whose tokens are English description
  // words ("detect", "network", "group") rather than evidence, so their token
  // sets barely intersect and the evidence audit scored the Turla pair ZERO.
  // The two tools are complementary in exactly that way — evidence pairs BOUNDED
  // rules well and prose chains badly.
  "Turla Snake Rootkit Network Indicator": "Turla Snake/Uroburos Rootkit",
  "Open Source Package Dependency Confusion": "Dependency Confusion Attack",
  "Prototype Pollution Attack in JavaScript": "Prototype Pollution Attack",
  // Renamed, not retired. Its conditions are IDENTICAL to "Port Scan - Single
  // Source Hitting Many Destination Ports" and only the aggregation differs: that
  // rule counts DISTINCT PORTS, which is what defines a scan, while this one
  // counts denies and reaches fifteen from a single port being hammered. Calling
  // both a port scan meant a blocked brute force raised one under a title
  // asserting a breadth nobody had checked.
  "Port Scan - Firewall Mass Deny From One Source": "Firewall Deny Burst From One Source",
  // ── 2.1109.0 ─────────────────────────────────────────────────────────────
  // Eight duplicates, and the first batch found BEFORE any of them was rewritten
  // rather than after. tools/rule-evidence-overlap-audit.mjs exists because the
  // previous release rewrote three rules that a rule already covered, and only a
  // full corpus run said so. Four of the eight below were named by that tool.
  //
  // Both members of these three pairs were dead prose chains, so each pair is one
  // rule now and the survivor is rewritten on evidence:
  "Backup Server Admin Credentials Accessed": "Backup System Credential Access",
  "Royal Ransomware Network Discovery": "Royal Ransomware Indicators",
  "Mobile Device SIM Swap Attack": "SIM Swapping Attack Indicator",
  "Smart Contract Reentrancy Attack": "Web3/Blockchain Smart Contract Exploit",
  // And these four duplicated a rule that was already correct — three of them
  // rules rewritten in the last two releases, which is how a prose chain hides:
  // it never fires, so nothing reveals that something else covers it.
  "SWIFT Financial Fraud": "SWIFT Network Unauthorized Transaction",
  "Ivanti Connect Secure Command Injection (CVE-2023-46805)": "Ivanti Connect Secure Zero-Day",
  "OT/ICS Modbus Protocol Anomaly": "OT Protocol Anomaly Detected",
  "Persistence via Windows Accessibility Features": "Accessibility Feature Hijacking (Sticky Keys)",
  // ── 2.1107.0 ─────────────────────────────────────────────────────────────
  // Two prose chains for one technique in two packs, both carrying TRITON and
  // "SIS bypass". A safety instrumented system is the last thing between a
  // process excursion and people being hurt; its bypass deserves one unambiguous
  // alert, not two competing ones.
  "Safety System Tampering Detected": "Safety Instrumented System Bypass",
  // Three rules rewritten on real evidence in this same release, then retired
  // into rules that already covered the ground correctly — each pair fired
  // together on every event they shared. The rewrites were redundant BEFORE they
  // were written, and only the multiplicity bench said so. The lesson is a
  // process one: check the technique's neighbourhood before rewriting, not after.
  "Email Account Takeover - Rule Creation Post-Login": "Business Email Compromise Setup",
  "Kubernetes ClusterRoleBinding Privilege Escalation": "Kubernetes RBAC Cluster Admin Binding Created",
  "Use-After-Free Memory Corruption Detected": "Use-After-Free Memory Exploitation",
  // Renamed, not merged. Two web-shell rules shared their request-side tokens
  // (c99, b374k, China Chopper, ?cmd=) and fired together; those describe a
  // REQUEST, which "Web Shell Upload or Access Detected" owns. What is left in
  // this one is the shell's SOURCE — eval on request input, shell_exec, passthru
  // — seen by a file-integrity monitor rather than by watching traffic. The old
  // name said nothing about which of the two it was.
  "Web Shell Detection": "Web Shell Code Constructs in a Served File",
  // ── 2.1104.0 ─────────────────────────────────────────────────────────────
  // Two rules for one artefact, in two packs, firing together on every event
  // they shared — named by the multiplicity bench, not by reading them.
  "Cobalt Strike Named Pipe Communication": "Cobalt Strike Named Pipe Detected",
  // ── 2.1098.0 ─────────────────────────────────────────────────────────────
  // Found by the multiplicity bench, not by reading names: a single container
  // escape raised FOUR alerts, and two of them were this pair reading the same
  // hostPath spec. The survivor is named for what is actually observed — a
  // writable mount is a PRECONDITION for an escape, not an escape — and it
  // carries the readOnly logic the retired rule lacked, which is what stopped it
  // alerting on a read-only timezone mount.
  "Container Escape via Host Mount": "Writable Host Path Mounted in Container",
  // The multiplicity bench named all three of these: rules that fired together on
  // 100% of the events they shared. Reading their names would not have found any
  // of them.
  //
  // "Antivirus Process Tampering" was a third rule for `sc stop <sensor>`. The
  // split kept is by ACTION — protection STOPPED (Security Tool Disabled) versus
  // the agent REMOVED (EDR Agent Tampered or Uninstalled) — because those have
  // different remediations. Its unique verbs and seven service names were unioned
  // into the survivor.
  "Antivirus Process Tampering": "Security Tool Disabled",
  // Retired into the rule it duplicated, even though this one had been rewritten
  // on real evidence a release earlier. The Azure rule is the better of the two:
  // it carries the directory role GUID, which keeps matching after a display-name
  // change. Being newly written is not a reason to survive.
  "Microsoft 365 Admin Role Added via Graph API": "Azure Global Administrator Role Assigned",
  // A prose chain ("7z.*-p.*\\.zip") that is a strict subset of the rewritten
  // staging rule, which reads the same archiver flags without the ordering.
  "Archive File Created with Unusual Password": "Data Staging Before Exfiltration",
  // Renamed because its scope grew: it now reads the backup SERVICE being stopped,
  // not only a job or schedule being deleted.
  "Backup Job Disabled or Deleted": "Backup Service or Job Disabled or Deleted",
  // ── 2.1092.0 ─────────────────────────────────────────────────────────────
  // Two rules that shipped under one CVE from two different packs. The survivor
  // already matched the payload itself; the retired one held only prose chains,
  // every alternative of which was a strict subset of the survivor's first
  // branch ("spring4shell.*exploit" cannot match anything "spring4shell" does
  // not). The collision audit scored the pair 0.67 and it sat unreviewed.
  "Spring4Shell Exploitation Attempt (CVE-2022-22965)": "Spring4Shell Exploitation Attempt",
  // Both were prose chains for one CVE and one framework, shipped from separate
  // packs. Rewriting the survivors is what surfaced them: the rewritten rule and
  // the duplicate fired together on the same evidence line.
  "PrintNightmare Exploit Detection": "PrintNightmare Exploitation",
  "Metasploit Framework Activity": "Metasploit Framework Activity Detected",
  "Metasploit Meterpreter Session Detected": "Metasploit Framework Activity Detected",
  // WITHDRAWN, not renamed. This was a second prose chain for the same technique
  // as "EDR Agent Tampered or Uninstalled" and was named for an uninstall it had
  // no way to observe. The first fix renamed it to cover disabling-in-place
  // instead — until checking the neighbourhood showed T1562.001 already has five
  // rules, two of them Defender-specific and both good. Renaming would have made
  // a sixth rule for ground already covered, which is the backlog this release is
  // trying to shrink. Its evidence lives in "Windows Defender Real-Time
  // Protection Disabled", "Windows Defender Exclusion Added" and "Security Tool
  // Disabled"; nothing is lost by it going away.
  "Security Agent Uninstall Detected": null,
  // Renamed only; the pattern was already good. It claimed to have ruled out a
  // sanctioned engagement, and nothing in it consults a change calendar.
  "Exploitation Framework Detected Without Authorized Change": "Exploitation or Post-Exploitation Framework Executed",
  // A three-way cluster for one CVE, found by writing a decoy rather than by
  // reading names: a WSUS record saying KB4565351 had been APPLIED raised two
  // criticals, because naming a CVE is what patch reporting does all day.
  "MS-NRPC Zerologon Exploitation": "Zerologon Exploitation Attempt",
  "ZeroLogon (CVE-2020-1472) Exploitation": "Zerologon Exploitation Attempt",
  // Folded into the multi-protocol rule, which now carries the same
  // outside-the-baseline qualifier this one had. Three rules were alerting on a
  // single Modbus write, and a Modbus write is what the protocol is FOR.
  "Modbus Coil / Register Write from Unexpected Host": "OT Protocol Anomaly Detected",
  // ── 2.1089.0 ─────────────────────────────────────────────────────────────
  // A three-way actor cluster: one group split across two verticals plus a
  // general rule, none of which could fire. And a third rule for /etc/passwd,
  // which already had a survivor two releases ago — the name differed by the
  // word "Linux", so the collision audit had it at 0.75 and it was judged then
  // as possibly distinct. It is not.
  "Lazarus Group Cryptocurrency Attack Pattern": "Lazarus Group Activity Detected",
  "Lazarus Group DPRK Financial Attack Pattern": "Lazarus Group Activity Detected",
  "Linux PAM Module Modification": "Linux PAM Module Backdoor",
  "Linux /etc/passwd or /etc/shadow Modification": "/etc/passwd or /etc/shadow Modified",
  // ── 2.1087.0 ─────────────────────────────────────────────────────────────
  // A FIVE-way deception cluster: four rules describing "a decoy was touched" in
  // four vocabularies, none of which could fire because each needed its own
  // verdict word. The survivor crosses every deception noun with every access
  // verb, so a fifth spelling will not need a sixth rule.
  "Honey Credential Used in Authentication": "Honeypot / Canary Token Triggered",
  "Honey User Account Login Attempt": "Honeypot / Canary Token Triggered",
  "Honeypot Credentials Used in Production": "Honeypot / Canary Token Triggered",
  "Honeypot Service Accessed": "Honeypot / Canary Token Triggered",
  "IcedID Banking Trojan C2 Communication": "IcedID/BokBot Banking Malware",
  "Ransomware Mass File Rename": "Ransomware File Extension Mass Change",
  "Communication with Known Malware C2 Infrastructure": "Connection to Known Malware C2 Infrastructure",
  // Exposed the same way as the LD_PRELOAD and container-exec pairs before it:
  // the rewrite made one side fire, and the multiplicity bench named its twin.
  "HMI Remote Access Unauthorized": "HMI Remote Access from Unexpected Location",
  // A strict subset: "Ransomware Indicator" already read `hive` next to a ransom
  // word, so the Hive-specific rule could only ever add a second alert.
  "Hive Ransomware Indicators": "Ransomware Indicator",
  // ── 2.1080.0 ─────────────────────────────────────────────────────────────
  // The audit's fourth tier, 0.60-0.99. The pairs are getting harder to judge:
  // at this overlap a name can differ by two real words and still be one
  // detection, or differ by one and be two. Each of these was read alongside its
  // twin's PATTERN before being retired, not just its name.
  "Reflective DLL Injection": "DLL Injection or Reflective Loading",
  "Container Process Execution Anomaly": "Container Process Execution via exec",
  "LD_PRELOAD Hijacking Detected": "Linux LD_PRELOAD Hijacking",
  "Kernel Driver Exploitation": "Kernel Driver Exploitation (BYOVD)",
  "GDPR Data Subject Request Data Over-Access": "GDPR Data Subject Request System Access",
  "Living-Off-the-Land Binary (LOLBin) Abuse Chain": "Living-Off-the-Land Binary Execution Chain",
  "Email Attachment Malware Detected": "Malicious Email Attachment Detected",
  "Container Escape Attempt Detected": "Container Runtime Escape Detected",
  "Large File Upload to Personal Storage": "Large File Upload to External Storage",
  // Two the NAME audit could not see, found by the multiplicity bench the moment
  // the merges above made their twins fire. "Linux LD_PRELOAD Hijacking" scored
  // below the reporting threshold against "…Injection"; "Container Process
  // Execution via exec" shares almost no words with "Kubernetes Pod Exec into
  // Running Container". This is the audit's stated blind spot, demonstrated —
  // and the reason the older, slower instrument is still worth running.
  "Linux LD_PRELOAD Hijacking": "Linux LD_PRELOAD Injection",
  "Container Process Execution via exec": "Kubernetes Pod Exec into Running Container",
  // A multi-cloud duplicate, plus a name that was narrower than the rule. The
  // survivor keys on 169.254.169.254, which is the metadata address on AWS, Azure
  // and GCP alike — so calling it "AWS EC2" told a responder it covered one cloud
  // when it covers three.
  "Cloud Metadata Service IMDS Abuse": "Cloud Instance Metadata Service (IMDS) Abuse",
  "AWS EC2 Instance Metadata Service Abuse": "Cloud Instance Metadata Service (IMDS) Abuse",
  // ── 2.1075.0 ─────────────────────────────────────────────────────────────
  // The audit's third tier, 0.66-0.99. Two three-way clusters this time: COM
  // object hijacking under three names, and four kernel-module rules that were
  // really two detections (a module loading, and a module being a rootkit).
  // "Kubernetes Secret Bulk Enumeration" is the plainest case yet — its first
  // condition was `contains "kubernetes"`, which is every line a cluster emits.
  "COM Object Hijacking for Persistence": "COM Object Hijacking",
  "Windows COM Object Hijacking": "COM Object Hijacking",
  "Linux Kernel Module Rootkit Insertion": "Linux Kernel Module Rootkit",
  "Kernel Module Loaded": "Linux Kernel Module Loaded",
  "Return-Oriented Programming Chain Detected": "Return-Oriented Programming (ROP) Chain Detected",
  "Heap Spray Attack Pattern": "Heap Spray Shellcode Pattern Detected",
  "Fast-Flux DNS Infrastructure Detected": "Fast Flux DNS Detected",
  "Kubernetes Secret Bulk Enumeration": "Kubernetes Secret Enumeration",
  "Windows DCOM Lateral Movement": "DCOM Lateral Movement Detected",
  "WMI Subscription for Persistence": "WMI Event Subscription for Persistence",
  // ── 2.1074.0 ─────────────────────────────────────────────────────────────
  // The name-collision audit's second tier. The 1.00-score band is exhausted, so
  // these come from 0.75-0.99: names that differ by a real word rather than by
  // "Detected". In every pair one side was built out of verdict vocabulary and
  // could not fire, which is why none of them had ever co-fired in the bench.
  "AWS EC2 Instance Metadata Service v1 Abuse": "AWS EC2 Instance Metadata Service Abuse",
  "Image File Execution Options Injection": "Windows Image File Execution Options Injection",
  "Known Tor Exit Node Communication": "Tor Exit Node Communication",
  "XML External Entity (XXE) Injection": "XXE Injection Attack",
  "XML External Entity Injection Detected": "XXE Injection Attack",
  "Credential Access via Windows Credential Manager": "Credential Manager / Windows Vault Access",
  "Domain Generation Algorithm Traffic Detected": "Domain Generation Algorithm (DGA) Traffic",
  "Kubernetes Node Compromise via kubelet": "Kubernetes Node Compromise via Kubelet API",
  "Process Spawned from Unusual Parent": "Child Process Spawned from Unusual Parent",
  "Protocol Anomaly - Non-Standard Port Usage": "Protocol on Non-Standard Port (Protocol Anomaly)",
  "Docker Socket Mounted in Container": "Docker Socket Exposed or Mounted in Container",
  // ── 2.1070.0 ─────────────────────────────────────────────────────────────
  // The largest consolidation yet: FIVE clusters at once — three ADCS rules,
  // three token-impersonation rules, three FIN7 rules, two executive-impersonation
  // rules and a named-pipe pair. Found the same way as all the others: the
  // library was listed by name and the collisions were read off it. That is a
  // cheaper instrument than making each dead rule fire, and it should have been
  // run four releases ago.
  "ESC1 - ADCS Template Privilege Escalation": "Active Directory Certificate Services (ADCS) ESC1-8 Abuse",
  "ESC8 - ADCS Web Enrollment NTLM Relay": "Active Directory Certificate Services (ADCS) ESC1-8 Abuse",
  "Evilginx2 Reverse Proxy Phishing": "Adversary-in-the-Middle Phishing (AiTM)",
  "Executive Email Impersonation": "Business Email Compromise Detected",
  "Executive Impersonation Email Detected": "Business Email Compromise Detected",
  "FIN7 Carbanak Payment Card Attack": "FIN7 Carbanak Activity Detected",
  "FIN7 POS Malware Activity": "FIN7 Carbanak Activity Detected",
  "Token Impersonation for Privilege Escalation": "Token Impersonation / Token Theft",
  "Windows Token Impersonation/Theft": "Token Impersonation / Token Theft",
  "Named Pipe Impersonation for Privilege Escalation": "Named Pipe Impersonation",
  // Fourteen more, all found by the new name-collision audit in a single pass.
  // Every one is the same detection under two names that differ only by a filler
  // word — "Detected", "Attempt", a slash instead of a hyphen. None of them had
  // ever appeared in the multiplicity bench, because the bench can only see a
  // pair once BOTH sides fire on the same corpus event, and most of these were
  // built out of verdict vocabulary that never fires at all.
  "Account Lockout": "Account Lockout Detected",
  "DCOM Lateral Movement": "DCOM Lateral Movement Detected",
  "SMB Lateral Movement - Admin Share Access": "SMB Lateral Movement / Admin Share Access",
  "XXE Injection Attempt Detected": "XXE Injection Attack",
  "HTML Smuggling Email Attachment": "HTML Smuggling via Email Attachment",
  "Havoc C2 Framework Detected": "Havoc C2 Framework Activity",
  "USB Rubber Ducky/HID Attack": "USB Rubber Ducky / HID Attack",
  "USB HID Attack (Rubber Ducky)": "USB Rubber Ducky / HID Attack",
  "Hypervisor Escape Attempt Detected": "Hypervisor Escape Attempt",
  "ARP Spoofing / Cache Poisoning": "ARP Spoofing / ARP Cache Poisoning",
  "WMI Event Subscription Persistence": "WMI Event Subscription for Persistence",
  "Signed Binary Proxy Execution - Msiexec": "Signed Binary Proxy Execution via msiexec",
  "DICOM Medical Imaging System Unauthorized Access": "DICOM Medical Imaging System Access",
  // The retired phishing rule matched `url.*clicked` and `proxy.*allow`, which is
  // every allowed web request with a click in it. The survivor needs the message
  // to say the URL was a phish.
  "Phishing Link Clicked - Multiple Users": "Phishing Link Clicked by Multiple Users",
  // ── 2.1067.0 ─────────────────────────────────────────────────────────────
  // Three rules for one deepfake. All three were built from `deepfake.*detect`
  // phrasings, so none of them fired and the triplication never showed up in the
  // multiplicity bench — the same blind spot every cluster this session has had.
  "DeepFake Audio/Video Used in Social Engineering": "AI-Generated Deepfake for Fraud",
  "Voice Cloning / Deepfake Audio Attack": "AI-Generated Deepfake for Fraud",
  // ── 2.1065.0 ─────────────────────────────────────────────────────────────
  // Two more, and the second is the plainest kind: "Credential Dumping Tool
  // Signatures" named five tools, and the survivor already named all five. A
  // strict subset can only ever produce a second alert for the same event.
  "Container Sensitive Mount Detection": "Container Escape via Host Mount",
  "Credential Dumping Tool Signatures": "Credential Dumping Tool Detected",
  // Found by a DECOY rather than by a rewrite: the benign template written for
  // the clean-scan case ("0 CRITICAL, 3 MEDIUM") raised this rule 100 times,
  // because its second condition was a bare `\bCRITICAL\b`. Same defect as the
  // survivor's, in a rule nobody was looking at.
  "Container Image with Critical CVE Deployed": "Container Image Critical Vulnerability",
  "ConnectWise ScreenConnect Exploit (CVE-2024-1708/1709)": "CVE-2024-1709 ConnectWise ScreenConnect Authentication Bypass",
  // Three reverse-shell rules for one bash one-liner, and a Run-key pair whose
  // names differ by the word "Windows". Neither showed up until this release's
  // rewrites pushed the corpus past them.
  "Reverse Shell Detection": "Reverse Shell Detected on Linux",
  "Linux Reverse Shell Execution": "Reverse Shell Detected on Linux",
  "Registry Run Key Persistence": "Windows Registry Run Key Persistence",
  "Container Breakout via CVE Exploit": "Container Runtime Escape Detected",
  // ── 2.1062.0 ─────────────────────────────────────────────────────────────
  // Five more clusters, found the same way as the ones below: a rule that could
  // not fire was rewritten on real evidence, and the rules it had silently
  // duplicated for years became visible the moment it started firing. Three of
  // these were bootkit rules describing one event in one vocabulary.
  "Badge Cloning/Physical Access Anomaly": "Badge Cloning Suspected",
  "Boot or Pre-OS Malware (Bootkit)": "Bootkit Installation Detected",
  "Boot/Pre-OS Bootloader Persistence": "Bootkit Installation Detected",
  "BlackCat/ALPHV Ransomware Precursor": "ALPHV/BlackCat Ransomware Indicators",
  "Business Email Compromise - Wire Transfer Request": "Business Email Compromise Detected",
  // Two more, both exposed by a rewrite in this same release. The BCD pair
  // differed by four words in the name and nothing in the evidence; the survivor
  // is the one whose pattern reads bcdedit properly, at HIGH — `bcdedit /set`
  // is also how an administrator troubleshoots a boot problem.
  "Cached Kerberos Ticket Golden Ticket Indicators": "Golden Ticket Attack Detected",
  "Windows Boot Configuration Data (BCD) Modification": "Windows Boot Configuration Modified",
  // The clearest name collision in the library: two criticals on the same AD
  // object, differing by the letters "AD ", mapped to two different techniques.
  "AD AdminSDHolder Modification": "AdminSDHolder Modification",
  // ── 2.1059.0 ─────────────────────────────────────────────────────────────
  // Five rules were one AMSI detection written five times, and the pair below
  // was one Log4Shell detection written twice. Neither cluster had ever shown up
  // in the multiplicity bench for the same reason the pairs below it never did:
  // rules that cannot fire never co-fire. Rewriting one member of each cluster
  // on real evidence is what made the rest visible — and cost five alerts per
  // AMSI bypass until they were folded in.
  "AMSI Bypass Attempt": "AMSI / ETW Bypass Attempt",
  "AMSI Bypass Detected": "AMSI / ETW Bypass Attempt",
  "AMSI Bypass Attempt Detected": "AMSI / ETW Bypass Attempt",
  "AMSI Bypass Technique Detected": "AMSI / ETW Bypass Attempt",
  "Apache Log4j JNDI Callback Detected": "Log4Shell / Log4j Exploit Attempt",
  "Tailgating Incident Reported": "Tailgating / Piggybacking Detected",
  // Two more pairs the same sweep turned up. The Sliver pair is the clearest
  // case in the library: the retired rule's pattern was one alternation written
  // out three times in a row, and the survivor said the same thing once.
  "Sliver C2 Framework Detected": "Sliver C2 Framework Activity",
  "Linux /etc/passwd Modification": "/etc/passwd or /etc/shadow Modified",
  // Two more pairs that had never co-fired for the same reason as the pairs
  // below: neither side could fire. Both members of each pair were built out of
  // `<thing>.*detect` phrasings, so the duplication was invisible to the
  // multiplicity bench — two rules that never fire never fire together. The
  // survivor in each pair is the one now rewritten on real evidence.
  "ALPHV/BlackCat Ransomware Group": "ALPHV/BlackCat Ransomware Indicators",
  "AiTM Phishing Session Cookie Hijack": "Adversary-in-the-Middle Phishing (AiTM)",
  // The rule name promised a check the rule never made. Every signal it reads —
  // GitHub secret scanning, gitleaks, trufflehog, a raw key in a commit — is
  // just as true of a private repository, and suppressing those would be worse
  // than the inaccurate name. Renamed to what it actually finds.
  "API Key Exposed in Public Repository": "Secret Committed to a Source Repository",
  // ── 2.1057.0 ─────────────────────────────────────────────────────────────
  // Another pair that had never co-fired because neither side could fire: the
  // chemical-dosing rule and the facility rule described the same Oldsmar-shaped
  // event in two sets of verdict vocabulary. The survivor reads the setpoint.
  "Water Treatment SCADA Chemical Dosing Manipulation": "Water Treatment Facility Attack",
  // ── 2.1054.0 — duplicate pairs the dead-branch sweep exposed ─────────────
  // Each pair described one signal in two rules, and BOTH sides were mostly
  // verdict vocabulary — which is why neither had ever fired and neither had
  // shown up as duplication: two rules that cannot fire never co-fire. The
  // survivor is the one now rewritten on real evidence.
  "Medical Device Network Anomaly": "Medical Device Network Communication Anomaly",
  "BGP Hijacking Detected": "BGP Route Hijacking Detected",
  "Safety System Compromise Attempt": "Safety Instrumented System (SIS) Attack",
  "iOS Jailbreak Detection Bypass": "iOS Jailbreak Detected",
  // ── 2.1050.0 — two rules a rewrite could not honestly save ───────────────
  // Both had every branch waiting on a verdict word, and neither has evidence
  // to key on instead. "Food Safety SCADA System Intrusion" was OT with a
  // vertical label on it — pasteurisation runs on the same Modbus and
  // EtherNet/IP that "OT Protocol Anomaly Detected" now reads properly, and
  // inventing food-specific evidence would have been speculation dressed as
  // detection. "Unpatched Critical Vulnerability Exploited" is a CORRELATION
  // — a vulnerability finding joined to an exploit attempt — with no single
  // line to match; the exploit-attempt rules already cover the half that has
  // one.
  "Food Safety SCADA System Intrusion": "OT Protocol Anomaly Detected",
  "Unpatched Critical Vulnerability Exploited": null,
  // ── 2.1033.0 — the second duplicate-cluster pass ─────────────────────────
  // Six more rules that fired on the survivor's records and it on theirs. The
  // withdrawn side was in every case the weaker pattern: unbounded `.*`
  // bridges across the whole record, or a branch asking the log to call
  // itself an `escape` / `bypass` / `attempt`.
  "AWS Console Login Failure": "AWS Failed Console Login",
  "PrintNightmare Exploitation Attempt": "PrintNightmare Exploitation",
  "SSL/TLS Certificate Pinning Bypass Attempt": "TLS Certificate Pinning Bypass",
  "Container Escape Attempt": "Container Runtime Escape Detected",
  "Ransomware Activity - Mass Rename or Ransom Note": "Ransomware Ransom Note Created",
  "Kubernetes ClusterRole Binding to Admin": "Kubernetes RBAC Cluster Admin Binding Created",
  // ── 2.1028.0 — duplicate families the multiplicity sweep exposed ─────────
  // Each of these fired on the survivor's records and the survivor on theirs.
  // Where the withdrawn rule carried evidence the survivor lacked, that
  // evidence moved into the survivor first (see the patterns above); where it
  // carried only VERDICT vocabulary — `.*abuse`, `.*snooping.*detect`,
  // `destruction.*DROP` — nothing moved, because no product emits its own
  // verdict and the rule could never have fired on a real event.
  "Kerberoasting - SPN Service Ticket Request Anomaly": "Kerberoasting Attack Detected",
  "BloodHound/SharpHound AD Enumeration": "Active Directory Enumeration",
  "LDAP Reconnaissance Against Active Directory": "Active Directory Enumeration",
  "Browser Saved Password Extraction": "Browser Credential Theft",
  "Browser History and Saved Credentials Discovery": "Browser Credential Theft",
  "Database Table Destruction": "Database - Bulk DELETE or DROP Statement",
  "Database Schema Modification in Production": "Database - Bulk DELETE or DROP Statement",
  "Password Spraying from Internal Host": "Password Spray - Failed Logins to Multiple Accounts",
  "Windows Event 4625 - Account Lockout Spike": "Password Spray - Failed Logins to Multiple Accounts",
  "Network Scan Following Initial Compromise": null,
  // ── Four rules that raised a SECOND alert for an event already alerted on ──
  // Added and withdrawn in the same development cycle. An agent event has two
  // routes to an alert: a correlation rule, and direct promotion on its category
  // (AGENT_DETECTION_CATEGORIES in agentDetectionAlerts.ts). The agent-coverage
  // audit only measures the first, so "no rule matches" read as "no alert" when
  // it meant "alerted by the other path". Measured with classifyAgentDetection:
  // all four of these events already promote, so each rule doubled the alert on
  // one of the four highest-severity signals the agent produces.
  //
  // Withdrawn, not renamed: the surviving path is not a rule, so there is no row
  // to point these at. Registered here rather than simply deleted because any
  // database that ran a seed while they existed still holds them.
  "Rootkit - Process Hidden From Process Listing": null,
  "Rootkit - Listening Socket Hidden From Netstat": null,
  // These two also duplicated rules the library ALREADY had — "eBPF Program
  // Loaded - Potential Rootkit" and "Process Injection via ptrace Detected".
  "Process Attached To Another Process With ptrace": null,
  "BPF Program Loaded By A Non-Agent Process": null,

  // ── One event, five alerts ────────────────────────────────────────────────
  // The alert-multiplicity bench measures how many rules fire on a single real
  // attack line. Creating one user account raised FIVE alerts; adding one
  // account to Administrators raised three; a pass-the-hash raised two criticals
  // under the same title. That is not defence in depth, it is the same sentence
  // said several times, and it is paid for in triage time by whoever is on call.
  //
  // Each survivor's pattern was widened to the UNION of what it absorbs and
  // proven a superset case-by-case before the others were removed, so no line
  // the library previously matched stops matching.
  "Pass-the-Hash Authentication Detected": "Pass-the-Hash Detected",
  "Pass-the-Hash Attack Detected": "Pass-the-Hash Detected",
  "DCSync Attack - Domain Replication Request": "DCSync Attack - Directory Replication Request",
  "DCSync Attack Detected": "DCSync Attack - Directory Replication Request",
  "DCSync Attack Detected (variant 2)": "DCSync Attack - Directory Replication Request",
  "Server-Side Request Forgery (SSRF) Attack": "Server-Side Request Forgery (SSRF)",
  "Server-Side Request Forgery (SSRF) (variant 2)": "Server-Side Request Forgery (SSRF)",
  "Master Boot Record Wiper Detected": "Master Boot Record Overwrite",
  "Disk Content Wipe via dd Command": "Disk Encryption or Wiper Activity",
  "GCP IAM Policy Widened": "GCP IAM Policy Modified",
  // Cloud duplicates found by settling the conjunction audit's SPLIT list with
  // real audit records: three rules on one GCP setIamPolicy, two on one firewall
  // insert, three on one Entra role assignment.
  "GCP IAM Binding to Primitive Owner Role": "GCP IAM Binding with Primitive Role",
  "GCP Firewall Rule Allows Unrestricted Ingress": "GCP Firewall Rule Allowing All Traffic",
  "Azure AD Privileged Role Assignment": "Azure Global Administrator Role Assigned",
  "O365 Global Admin Role Assigned": "Azure Global Administrator Role Assigned",
  "NTDS.dit Database Dump Attempt": "NTDS.dit Active Directory Database Theft",
  "AWS CloudTrail Logging Disabled": "AWS CloudTrail Disabled",
  "CloudTrail Logging Disabled in AWS Account": "AWS CloudTrail Disabled",
  "Event Log Tampering Detected": "Log Clearing Detected",
  "Windows Event Log Cleared": "Log Clearing Detected",
  "Log Clearing or Deletion Detected": "Log Clearing Detected",
  "WMI Lateral Movement": "WMI Lateral Movement via Remote Process Creation",
  "Database Command Shell Execution": "Database Stored Procedure Abuse",
  "Database Stored Procedure Abuse (variant 2)": "Database Stored Procedure Abuse",
  "Database Stored Procedure Abuse (variant 3)": "Database Stored Procedure Abuse",
  // Four out-of-box rules on one bucket being opened to the world. The Azure
  // and GCS rules are untouched — those are different products, not duplicates.
  "AWS S3 Bucket Public Access Enabled": "AWS S3 Bucket Made Public",
  "AWS S3 Bucket Made Public (variant 2)": "AWS S3 Bucket Made Public",
  "Cloud Storage Public Exposure": "AWS S3 Bucket Made Public",
  "S3 Bucket Policy Made Public": "AWS S3 Bucket Made Public",
  // Four rules for one miner, four for one `reg save HKLM\SAM`.
  "Cryptomining Process Detected": "Cryptomining Activity",
  "Cryptomining Pool Connection Detected": "Cryptomining Activity",
  "XMRig Monero Miner Detected": "Cryptomining Activity",
  "Registry Hive Extraction for Offline Cracking": "SAM / NTDS Database Access",
  "SAM Database Dump Attempt": "SAM / NTDS Database Access",
  "SAM Database Offline Dumping": "SAM / NTDS Database Access",
  // Each of these shipped TWICE under one name — the seeder renamed the second
  // apart into "(variant 2)". Both twins were pure analyst vocabulary; the
  // survivor now reads the observable, so keeping the twin would only mean one
  // rule that works and one that never can, both alerting under the same name.
  "DCOM Lateral Movement Detected (variant 2)": "DCOM Lateral Movement Detected",
  "DLL Search Order Hijacking (variant 2)": "DLL Search Order Hijacking",
  "Linux Capabilities Abuse for Privilege Escalation (variant 2)": "Linux Capabilities Abuse for Privilege Escalation",
  // LOLBin duplicates: two rules for rundll32, three for regsvr32, three for
  // mshta — each set carrying the SAME sub-technique at different severities,
  // so one squiblydoo raised three alerts and the analyst had to pick which
  // severity to believe.
  "T1218.011 Rundll32 Unusual Execution": "LOLBin - RunDLL32 Suspicious Execution",
  "COM Scriptlet (SCT) Execution via Regsvr32": "LOLBin - Regsvr32 COM Scriptlet",
  "Regsvr32 Scriptlet Execution (LOLBAS)": "LOLBin - Regsvr32 COM Scriptlet",
  "HTA (HTML Application) Execution": "MSHTA Scriptlet Execution",
  "LOLBin - MSHTA Used for Code Execution": "MSHTA Scriptlet Execution",
  // Three more one-event-many-alerts clusters: four rules on a SharpHound run,
  // five on a single mailbox forwarding rule, three on one schtasks line.
  "LDAP Reconnaissance - BloodHound / SharpHound": "Active Directory Enumeration",
  "LDAP Reconnaissance Detected": "Active Directory Enumeration",
  "BloodHound Active Directory Enumeration": "Active Directory Enumeration",
  "Email Rule Exfiltration Configuration": "Email Forwarding Rule Created to External Domain",
  "New Email Inbox Rule with Forward or Delete": "Email Forwarding Rule Created to External Domain",
  "Email Data Exfiltration Detected": "Email Forwarding Rule Created to External Domain",
  "Microsoft 365 Mailbox Export Rule Created": "Email Forwarding Rule Created to External Domain",
  "Scheduled Task Created - Suspicious Binary": "Suspicious Scheduled Task Created",
  "Scheduled Task Created for Persistence": "Suspicious Scheduled Task Created",
  // Nine rules crowded four Kerberos techniques and did not merely duplicate —
  // they MISLABELLED. One kerberoasting request raised six alerts, three naming
  // a different attack, because "a 4769 with RC4" had been written into the
  // silver-ticket, golden-ticket and pass-the-ticket patterns. An analyst
  // reading six alerts cannot tell which one is true; that is worse than one
  // alert with the right name on it.
  "Kerberos Silver Ticket Attack": "Silver Ticket Attack Detected",
  "Silver Ticket Kerberos Attack": "Silver Ticket Attack Detected",
  "Silver Ticket Attack Detected (variant 2)": "Silver Ticket Attack Detected",
  "Golden Ticket - Abnormal Kerberos TGT": "Golden Ticket Attack Detected",
  "Kerberoasting Attack Detected (variant 2)": "Kerberoasting Attack Detected",
  "Kerberoasting - SPN Service Ticket Request": "Kerberoasting Attack Detected",
  // Six rules for T1003.001, all critical. One procdump against lsass raised
  // five alerts; one mimikatz dump raised four. Folded into two that mean
  // different things — a behaviour and a named tool.
  "LSASS Memory Dump": "LSASS Process Memory Accessed",
  "LSASS Memory Dump via ProcDump": "LSASS Process Memory Accessed",
  "Mimikatz LSASS Memory Dump": "LSASS Process Memory Accessed",
  "Mimikatz Credential Dumping Activity": "Credential Dumping Tool Detected",
  // Two of the three same-named conditional-access definitions. The seeder had
  // renamed them apart, so these are the names actually sitting in customer
  // databases — retiring the source definitions alone would orphan those rows.
  "Azure AD Conditional Access Policy Disabled (variant 2)": "Azure AD Conditional Access Policy Disabled",
  "Azure AD Conditional Access Policy Disabled (variant 3)": "Azure AD Conditional Access Policy Disabled",
  "New User Account Created": "Windows Event 4720 - User Account Created",
  "Windows Event 4728/4732 - Privileged Group Membership Added": "User Added to Admin Group",
  "User Added to Privileged Group": "User Added to Admin Group",

  // Fired a HIGH alert on `user.mfa.factor.activate` — which is every new
  // starter enrolling MFA. The false-positive bench put it at 100/100 on a
  // routine Okta enrollment the moment a benign template for one existed. An
  // audit record is not a detection, and the attacker paths it was reaching for
  // are covered properly now: "MFA Requirement Removed from a User Account"
  // catches deactivation, and "Device Registration for MFA Bypass" catches an
  // admin registering a method on somebody else's account or resetting every
  // factor at once. Withdrawn rather than renamed — there is nothing left to
  // point the row at.
  "Okta MFA Factor Enrolled": null,

  // Fired a HIGH alert named "Brute Force" on ONE mistyped password (threshold 1),
  // while "Brute Force - 5 Failed Logins in 5 Minutes" already counted sshd
  // failures per source IP. Retargeted to the thing those do not distinguish:
  // authentication against accounts that do not exist.
  "SSH Brute Force Attack": "SSH User Enumeration - Repeated Logins for Nonexistent Accounts",

  // ── Threat-actor alias consolidation ──────────────────────────────────────
  // The library modelled the SAME actor under several names as separate rules,
  // so one detection raised several identical criticals. Measured: a SUNBURST
  // hit fired "APT29 Cozy Bear TTP Cluster" + "APT29 Cozy Bear TTPs Detected" +
  // "Midnight Blizzard" — three critical alerts for one event, and those are
  // three names for one group. A ShadowPad hit fired three APT41 rules; a
  // Cobalt Strike beacon fired three Cobalt Strike rules.
  //
  // Each survivor's pattern was widened to the UNION of the rules folded into
  // it and proven a superset before the others were removed, so no indicator
  // the library previously matched is lost — only the duplicate alerts are.
  "APT41 Dual-Use Tool Activity": "APT41 Activity Detected",
  "APT41 Double Dragon - POISONPLUG Malware": "APT41 Activity Detected",
  "APT29 Cozy Bear TTP Cluster": "APT29 Cozy Bear TTPs Detected",
  "Midnight Blizzard (Russian APT) Tactics": "APT29 Cozy Bear TTPs Detected",
  "Cobalt Strike Beacon Activity": "Cobalt Strike Beacon Indicator",
  "Cobalt Strike Beacon Detected": "Cobalt Strike Beacon Indicator",

  // ── 2.1062.0 ─────────────────────────────────────────────────────────────
  // The APT29 consolidation above retired the aliases the library carried AT
  // THE TIME, and nothing stopped a later pack from adding another. One did:
  // "Midnight Blizzard Russia-Nexus Credential Attack" shipped in pack12 as a
  // second enabled threshold-one CRITICAL whose pattern named the same actor —
  // SUNBURST, TEARDROP, NOBELIUM, APT29, Cozy Bear, Midnight Blizzard — so a
  // single SUNBURST detection was back to raising two identical criticals
  // (B52-DET-001). Its name promised credential/OAuth behaviour, but an earlier
  // fix had already removed those conditions for firing on routine app consent;
  // what remained was actor identification, which is the survivor's job. Its
  // six unique indicators were folded into the survivor's pattern first.
  //
  // `tools/rule-actor-alias-overlap-audit.mjs` (pnpm rules:aliases) now walks
  // representative indicators through the compiled library and fails on a
  // second threshold-one rule for the same actor family, so the next pack that
  // reintroduces one is caught before release rather than by an auditor.
  "Midnight Blizzard Russia-Nexus Credential Attack": "APT29 Cozy Bear TTPs Detected",

  // ── Sequences written as single-event ANDs (tools/rule-conjunction-audit) ──
  // The engine requires EVERY condition of a rule to hold on ONE log line
  // (realtimePipeline: `rule.conditions.every(...)`), and `ruleType` is not read
  // anywhere in the pipeline — so `ruleType: "sequence"` was decorative. These
  // two declared it and were built from two conditions describing events from
  // DIFFERENT systems, minutes to days apart. Neither could ever fire.
  //
  // Both were probed against the most favourable real vendor line each could
  // ever see, and each half fired the RIGHT existing rule while the kill-chain
  // rule itself stayed silent:
  //
  //   vssadmin delete shadows      → "Shadow Copy Deletion", "Ransomware
  //                                   Pre-Deployment Reconnaissance"
  //   mail-gateway phishing click  → "Phishing Link / Malicious URL Clicked",
  //                                   "Phishing Email Detected"
  //
  // So withdrawing them removes no coverage — it removes two critical-severity
  // entries from the console that promised ransomware and multi-stage-intrusion
  // detection and delivered neither. Withdrawn, not renamed: there is nothing to
  // rename them TO, and the observable halves already have owners.
  //
  // Not every multi-condition rule is like this. Six others the audit flagged
  // were checked the same way and every one fired on a real vendor record —
  // "Exfiltration via Email Attachment Chain" among them. They were left alone.
  // ── One wmic line, seven alerts (tools/bench-alert-multiplicity.ts) ───────
  // Four of the seven were the SAME detection — a remote process created over
  // WMI — under four names. The survivor's pattern was widened to the union of
  // all three retired patterns and every retired alternative re-checked against
  // it before this was written, so no wmic invocation the library matched before
  // is lost; three duplicate criticals per event are.
  "WMI Lateral Movement Execution": "WMI Lateral Movement via Remote Process Creation",
  "WMI Remote Process Execution": "WMI Lateral Movement via Remote Process Creation",
  "LOLBin - WMIC Remote Process": "WMI Lateral Movement via Remote Process Creation",

  // One wbadmin+bcdedit ransomware line raised FIVE alerts, two of which were
  // the same boot-configuration detection at the same severity. The survivor's
  // pattern was widened to the union first and every retired alternative
  // re-checked against it. The CRITICAL variant is deliberately kept separate:
  // disabling recovery is a different severity from a developer enabling test
  // signing, and collapsing them would mean one of those two is wrong.
  "Boot Configuration Data Modification": "Windows Boot Configuration Modified",

  // One ransomware command line raised THREE criticals all saying "recovery was
  // destroyed", and one wmic line raised two saying "encoded PowerShell". Both
  // survivors were widened to the proven union of the retired patterns first —
  // `pwsh`, systemstatebackup, safeboot, reagentc, diskpart automount and
  // bcdedit-via-wmic were each unique to one retired rule — and every retired
  // alternative was re-checked against the survivor before this was written.
  "Ransomware Backup Catalog Deletion": "Shadow Copy Deletion",
  "Ransomware Inhibit System Recovery": "Shadow Copy Deletion",
  "PowerShell Encoded Command Execution": "Encoded PowerShell Execution",

  // Three families, nine rules, three detections. One xp_cmdshell line raised
  // three SQL-injection alerts; MOVEit and NoSQL were each written three times.
  // Every survivor was widened to the proven union of its retired patterns and
  // each retired alternative re-checked against it before this was written.
  "SQL Injection Attempt Detected": "SQL Injection Attempt",
  "SQL Injection Attack Pattern Detected": "SQL Injection Attempt",
  "MOVEit Transfer SQL Injection Exploitation (CVE-2023-34362)": "MOVEit Transfer SQL Injection (CVE-2023-34362)",
  "MOVEit Transfer SQL Injection Exploitation": "MOVEit Transfer SQL Injection (CVE-2023-34362)",
  "NoSQL Injection Attack (MongoDB/CouchDB)": "NoSQL Injection Attack (MongoDB / CouchDB)",
  "NoSQL Injection Attempt": "NoSQL Injection Attack (MongoDB / CouchDB)",

  // One privileged-pod creation raised FOUR alerts all saying the same thing.
  // The survivor was widened to the proven union of all three retired patterns
  // and each retired alternative re-checked against it before this was written.
  "Kubernetes Privileged Container Created": "Kubernetes Privileged Container Deployment",
  "Privileged Container Started": "Kubernetes Privileged Container Deployment",
  "Privileged Container Created": "Kubernetes Privileged Container Deployment",

  "Ransomware Kill Chain Sequence": null,
  "Kill Chain Indicator - Multi-Stage Attack Detected": null,

  // One root API call raised "AWS Root Account Used" (cloud library) AND "AWS
  // Root Account Usage Detected" (this one) — both critical, both saying the
  // same thing. The survivor's regex is a strict superset of the withdrawn
  // rule's, so this loses no detection; see cloudDetectionRules.ts where the
  // duplicate was removed from the source library.
  "AWS Root Account Used": "AWS Root Account Usage Detected",

  // ── Co-firing families found by tools/bench-alert-multiplicity.ts ─────────
  // That benchmark asks how many alerts ONE real attack raises, and reports rule
  // pairs that fire together on ≥80% of their joint events. A pair at 100% is
  // either the same detection written twice or one rule subsuming another. These
  // families were all at 100%: one shadow-copy deletion raised 4 criticals, one
  // 7045 raised 3 service alerts, one Volt Typhoon or Scattered Spider indicator
  // raised 3 criticals apiece.
  //
  // Each survivor absorbed the UNION of its family's alternatives — deduplicated
  // by canonical form, keeping the more general spelling of every equivalent pair
  // — and the result was proven to still match a probe derived from every original
  // alternative before the others were removed.
  "Ransomware Shadow Copy Deletion": "Shadow Copy Deletion",
  "Shadow Copy Deletion Detected": "Shadow Copy Deletion",
  "Volume Shadow Copy Mass Deletion": "Shadow Copy Deletion",
  "New Service Installed": "Windows Service Installed",
  "Windows EventID 7045 New Service Installed": "Windows Service Installed",
  "Windows Service Created with Suspicious Binary": "Service Installed - Suspicious Binary",
  "Volt Typhoon (Chinese APT) Tactics": "Volt Typhoon Living-Off-the-Land Activity",
  "Volt Typhoon China Nexus Living-Off-the-Land": "Volt Typhoon Living-Off-the-Land Activity",
  "Scattered Spider / UNC3944 Social Engineering": "Scattered Spider / UNC3944 Tactics",
  "Scattered Spider Social Engineering Pattern": "Scattered Spider / UNC3944 Tactics",

  // Conclusion-shaped: hunted for "MFA push bombing" / "MFA fatigue attack",
  // phrases no identity provider emits. The two rules that count the real wire
  // evidence — repeated DENIALS (5/user/15min) and repeated PROMPTS SENT
  // (8/user/10min) — are kept separate on purpose: they are different evidence
  // with different thresholds, not two spellings of one detection.
  "MFA Fatigue Attack (Push Bombing)": "MFA Fatigue Attack Detected",
  "DNS Tunneling Detected": "DNS Tunneling Indicator",
  "DNS Tunneling or Exfiltration Detected": "DNS Tunneling Indicator",

  // Three rules split one detection: beaconing to command-and-control. This
  // one was the weakest of the three and duplicated the survivor outright —
  // one condition where the survivor has two, a shorter suspicious-TLD list,
  // and threshold 10 against the survivor's 5, so the survivor fires first on
  // every event this could see. Its `ruleLogic.pattern: "periodic"` was not
  // honoured by the detection pipeline: nothing in realtimePipeline reads
  // `pattern`, so the interval analysis its name and description both
  // advertised was never computed and it ran as a plain count. The key is read
  // in exactly one place — the rule-preview endpoint, which compiles it as a
  // REGEX over message/source — so "periodic" acted as /periodic/i there and
  // the preview disagreed with production about the same rule. Its one
  // non-duplicated signal —
  // outbound connections to a Metasploit or Cobalt Strike listener port — was
  // merged into the survivor's destination condition rather than retired with
  // it.
  "Beaconing Behavior Detected": "C2 Beacon - Repeated Connections To Suspicious Host",

  // A RENAME, not a merger: same rule, same pack, now named for what it
  // measures. It promised periodicity the engine cannot compute and matched on
  // the word "beacon" appearing in a log line. It now counts DISTINCT source
  // IPs per external destination, which is a real question the threshold
  // engine can answer, so the name had to stop describing the other one.
  "C2 Beaconing — Periodic Outbound Connections": "C2 Beaconing — Multiple Internal Hosts To One External Host",
  "Directory Traversal Attack Detected": "Path Traversal Attack",

  // Five critical rules split one technique (T1611, container/VM escape), all
  // in the same category, three of them pure prose. Consolidated to three:
  // a runtime lane, a kernel-primitive lane, and a hypervisor lane.
  //
  // The cgroup rule's whole subject — the release_agent breakout — was already
  // covered better by the survivor, which matches the literal `release_agent`
  // rather than the English sentence `cgroup.*release.*agent.*escape`. Probed
  // against a real write to `notify_on_release`, the retired rule missed it: its
  // branch demanded the word "exploit" beside it. It also carried a branch for
  // `rdocker.*cgroup.*breakout`, which is not a program that exists.
  "Linux Container Escape via cgroup": "Namespace Escape on Linux",

  // Same technique, same severity, same category as the hypervisor rule it maps
  // to, and built worse: `vm.*escape|hypervisor.*exploit|qemu.*exploit` against
  // a survivor that reads VMware's real advisory-ID format and pairs CVEs with
  // hypervisor context. Its one distinct contribution — the `exploit` verb,
  // which is what vmkernel logs actually write — was merged into the survivor
  // rather than retired with it.
  "VM Escape Attempt Detected": "Hypervisor Escape Attempt",

  // Strictly subsumed, branch for branch, by the survivor — same technique
  // (T1003.003), same severity, same category, and every one of its seven
  // patterns is something the survivor already matches more broadly:
  // `ntds\.dit.*copy`, `ntds\.dit.*shadow` and `ifm.*ntds\.dit` against the
  // survivor's own ntds.dit branch; `ntdsutil.*snapshot` against
  // `ntdsutil[^\n]{0,60}(ifm|snapshot)`; `vssadmin.*ntds` against
  // `(vss|diskshadow|volume shadow|shadow copy)[^\n]{0,60}ntds`; and
  // `secretsdump.*ntds` against a bare `secretsdump`. Its `.*` bridges also
  // made it strictly WORSE at the same job: `ntds\.dit.*copy` demands the verb
  // AFTER the filename, so the standard shadow-copy theft command — which puts
  // `copy` first — passed it while matching the survivor.
  "NTDS.dit Extraction Attempt": "NTDS.dit Active Directory Database Theft",

  // Its entire subject was already covered, and covered better, by the rule it
  // maps to: 'SAML Response Manipulation' carries `XML[\s_-]?signature[\s_-]?
  // wrapping` and `\bXSW\b[^\n]{0,24}attack` as bounded branches, while this
  // rule asked for `XML.*signature.*wrapping.*attack` — four tokens in that
  // order across unbounded bridges. Probed with a real SimpleSAMLphp line
  // reporting two Signature elements in one assertion, the survivor fired and
  // this rule did not. Same technique (T1606.002), same severity, same category.
  "XML Signature Wrapping Attack": "SAML Response Manipulation",

  // The FIDO2 pair: two rules, same technique (T1556), both written as prose
  // chains, both UNTESTED, neither able to match a real WebAuthn rejection.
  // Probed against a signature-counter regression, an rpIdHash mismatch, an
  // origin outside the allowed list, a reused challenge and an explicit
  // cloned-authenticator line, the two of them matched nothing between them.
  // The survivor is rewritten on those mechanisms; this one's distinct terms
  // (clone, downgrade) were merged into it rather than retired with it.
  "Passkey/FIDO2 Bypass Attempt": "Passwordless Authentication Bypass Attempt",

  // Its NAME said runner compromise; its five patterns were all about secret
  // exfiltration — `GITHUB_TOKEN.*exfil`, `actions.*secret.*env.*print`,
  // `env.*GITHUB.*TOKEN.*POST` — and every one of them is something the rule it
  // maps to already matches, bounded and PROVEN, including the two shapes
  // probed here: a curl POST carrying $GITHUB_TOKEN, and `printenv | base64 |
  // curl`. The survivor also reads toJSON(secrets), ACTIONS_RUNTIME_TOKEN and
  // the common exfil sinks (webhook.site, requestbin, ngrok), so this rule
  // could not fire on anything the survivor missed.
  //
  // A REPLACEMENT RUNNER-LIFECYCLE LANE WAS CONSIDERED AND REJECTED. GitHub's
  // audit log does carry real action names for this — repo.self_hosted_runner_
  // registered, _online — and nothing in the library reads them. But registering
  // a runner is also exactly what an administrator does on a normal Tuesday, and
  // the audit event looks identical either way. A CRITICAL on every runner
  // registration would be worse than the gap it closed, so the gap is left open
  // and named rather than filled with something that fires on legitimate
  // administration.
  "GitHub Actions Self-Hosted Runner Compromise": "GitHub Actions Secrets Exfiltration",

  // WITHDRAWN WITH NO SURVIVOR, and the `null` is the honest answer rather than
  // a shrug. Both rules declared `ruleType: "sequence"` and expressed a
  // multi-stage attack as ANDed conditions. Conditions are evaluated against ONE
  // log entry — evaluateRule ands them over a single event — so the first rule
  // needed a single line saying lateral movement had succeeded AND that
  // privileges were escalated on the destination host, and the second needed one
  // line narrating phishing delivery, payload execution and persistence
  // installation together. No product writes those sentences, and the
  // `ruleType: "sequence"` label did not help: realtimePipeline never reads
  // ruleType, so it is display metadata with no engine behind it.
  //
  // Mapping them to a survivor would be dishonest, because the survivor would be
  // a single stage and the rule promised the correlation between stages. The
  // stages themselves are covered: a Type 10 logon raises 'RDP Lateral Movement
  // - New Host' (confirmed by probe), and phishing, execution and persistence
  // each have dedicated rules. What is gone is a promise the engine could not
  // keep, not a detection anybody had.
  "Lateral Movement Followed by Privilege Escalation": null,
  "Spear Phishing → Execution → Persistence Chain": null,

  // The fifth SOAR trigger, retired for a reason the other four escape: they
  // each read a verdict some product actually emits (Azure AD's riskState
  // confirmedCompromised, a DLP's action beside its policy, Defender's
  // ThreatName beside its Action), and no OS or IdP emits a verdict that a
  // privilege escalation was UNAUTHORISED — that judgement needs context the
  // log line does not carry. All five branches demanded the literal word
  // `confirmed`, so the rule asked the log to have already reached the
  // conclusion the rule exists to reach. `Sudo Privilege Escalation Attempt`
  // and `User Added to Admin Group` fire on the evidence itself; no playbook
  // loses a binding, because no playbook's ruleNames referenced any `SOAR:`
  // title.
  "Unauthorized Privileged Access - Revoke Trigger": null,

  // ── 2.1259.0 ─────────────────────────────────────────────────────────────
  // Five Azure cloud rules that shipped `enabled: false`. A disabled rule is
  // not harmless: it is counted, it is listed as coverage, and the reason it is
  // off stops being read. Every one of these was checked by REPLAYING a real
  // Azure record through the live pipeline rather than by reading the pattern,
  // and the replay disagreed with the recorded reason more than once.
  //
  // Four are duplicates — a live rule already fires on the same record, which
  // is why they map to it rather than to null:
  //
  //   · `Azure AD Global Admin Added` was disabled because "the role name lives
  //     in properties.targetResources, not operationName". THAT REASON IS
  //     FALSE. parseAzureLog flattens modifiedProperties into the message, so
  //     `Role.DisplayName="Global Administrator"` is right there — the rule
  //     would have worked. It is retired anyway, because
  //     `Azure Global Administrator Role Assigned` fires on the same event and
  //     re-enabling this one would only have added a second alert. Recording
  //     the correction matters more than the outcome: the next person to read
  //     that reason would have believed it.
  //
  //   · `Azure Subscription Transfer` wanted a `transferSubscription`
  //     operationName that Azure does not emit. The real one is
  //     Microsoft.Subscription/changeTenantRequests/accept/action, and
  //     `Azure Subscription Hijacking Attempt` already reads it.
  //
  //   · `Azure AD Suspicious Sign-In Detected` (riskState) and
  //     `Azure AD Sign-In from Unfamiliar Location` (unfamiliarFeatures) were
  //     both disabled because "the compact parsed message drops the nested risk
  //     property". The message does drop it — but that was never the whole
  //     surface: compileRule widens a POSITIVE test on `message` to the message
  //     AND the original raw line, so a nested property that survives in the raw
  //     record is matchable either way. Both reasons were therefore wrong, not
  //     merely incomplete. They are retired regardless, because
  //     `Azure AD Risky Sign-In` fires on both records on both ingest paths.
  "Azure AD Global Admin Added": "Azure Global Administrator Role Assigned",
  "Azure Subscription Transfer": "Azure Subscription Hijacking Attempt",
  "Azure AD Suspicious Sign-In Detected": "Azure AD Risky Sign-In",
  "Azure AD Sign-In from Unfamiliar Location": "Azure AD Risky Sign-In",

  // The fifth has no survivor, because the thing it promised is not in the
  // record. Entra writes `Reset user password` with the target as a UPN and no
  // indication of what the target's ROLE is, so "for Admin" cannot be decided
  // from the event — and an administrator resetting another user's password is
  // what a helpdesk does all day, so the unscoped version would be pure noise
  // at critical severity. Nothing fires on this record today and that is the
  // honest state: the detection needs role context the audit log does not
  // carry.
  "Azure AD Password Reset for Admin": null,

  // Same technique (T1048), same severity, same category as the rule it maps
  // to, and prose where that one is bounded. Two of its branches did real work
  // and were carried across rather than retired with it — high-side to low-side,
  // and an air-gap bridge — along with a fix for the branch that mattered most:
  // `SIPRNet.*to.*NIPRNet.*transfer` required the word "transfer" AFTER both
  // network names, so `SIPRNet to NIPRNet file movement blocked by cross domain
  // guard` matched nothing anywhere in the library. Probed before and after.
  "Classified System Network Boundary Violation": "Data Transfer Between Classification Levels",

  // A LOG LINE DOES NOT KNOW WHAT A DOCUMENT IS ABOUT. Both rules asked for a
  // business category — that a file is M&A due-diligence material, that a video
  // is an unreleased film — in a sentence written by a file server, which
  // records paths and byte counts and nothing else. Their patterns
  // (`M.A.*due.*diligence.*exfil`, `pre-release.*film.*steal`) waited for an
  // English description of the motive that no product emits, so both shipped
  // CRITICAL and inert.
  //
  // What IS observable is the mechanism, and it is already covered: probed with
  // a bulk pull from a virtual data room and from a media vault, both raised
  // 'Bulk File Download / Data Staging' — the rule they now map to — and one
  // also raised 'User Accessing Unusual Number of Distinct Resources'. Nobody
  // loses a detection here; the library loses two claims it could not keep.
  //
  // The business context could only re-enter through a data-classification
  // LABEL, which Purview and its peers do emit — but the label naming a
  // particular deal or title is chosen by each customer, so there is no pattern
  // to ship. That is a rule an operator writes, not one a vendor guesses.
  "M&A Due Diligence Data Exfiltration": "Bulk File Download / Data Staging",
  "Unreleased Content Data Theft": "Bulk File Download / Data Staging",

  // THE WORD "AND" WAS IN THE REGEX. Every branch read like
  // `vssadmin.*delete.*shadows.*AND.*encrypt` — the author wanted a conjunction
  // and wrote the English word inside the pattern, where it is a literal. The
  // rule therefore required a log line containing the letters A-N-D between the
  // two halves, which nothing writes. What it was reaching for is a two-stage
  // correlation (shadow deletion, then encryption) that the engine cannot
  // express at all: conditions are ANDed against ONE event. Shadow-copy deletion
  // is covered on its own — probed, `vssadmin delete shadows /all /quiet` raises
  // 'Shadow Copy Deletion' and 'Ransomware Pre-Deployment Reconnaissance'.
  "Ransomware Deployment Kill Switch": "Shadow Copy Deletion",

  // Prose over a mechanism two better rules already own. `mass.*file.*encrypt`
  // and `rapid.*file.*extension.*change` waited for an English summary, and its
  // threshold of 100 carried no groupBy at all, so it counted tenant-wide. The
  // survivor counts 20 renames per host against a real encrypted-extension list.
  "Mass File Encryption in Progress": "Ransomware File Extension Mass Rename",

  // A LOG LINE DOES NOT KNOW IT IS IN A HOSPITAL. `hospital.*ransomware`,
  // `patient.*care.*ransomware` — the sector is context the operator already has
  // (it is their own network), not something an endpoint agent writes. The
  // ransomware itself is what is observable, and the library detects it: this
  // maps to the general indicator rule, which fires on the same evidence without
  // asking the log to name the industry.
  "Ransomware Targeting Hospital": "Ransomware Indicator",

  // Near-identical to the rule it maps to, in name and in pattern: both matched
  // HOW_TO_DECRYPT / RESTORE_FILES / YOUR FILES ARE ENCRYPTED wording at critical
  // severity, and a probe on a single `HOW_TO_DECRYPT.txt` creation showed both
  // matching. The survivor carries the richer pattern — `_readme`, `#Recovery`,
  // and a `.onion` address beside decrypt/ransom/bitcoin wording — and its own
  // inert pivots have been removed in this release, so it is the one that can
  // actually count.
  "Ransomware Ransom Note Created": "Ransomware Note File Dropped",

  // Six rules fired on one "security group opened to 0.0.0.0/0" event. The
  // survivor is the best-built of them: two ANDed conditions, cloud-agnostic
  // (it catches an Azure NSG "any source" rule the AWS-specific ones miss), and
  // it covers the `any source` / `allow all` phrasings as well as the literal
  // 0.0.0.0/0. Retiring "…Modified to Allow Inbound" also removes a false
  // positive outright: it matched AuthorizeSecurityGroupIngress alone, so a
  // routine grant of 443 to 10.0.0.0/8 raised a HIGH alert.
  "Cloud Security Group Overly Permissive Inbound": "Security Group Rule Allows All Traffic",
  "AWS Security Group Opened to Internet": "Security Group Rule Allows All Traffic",
  "AWS Security Group Modified to Allow Inbound": "Security Group Rule Allows All Traffic",

  // Five rules fired on one "admin policy attached" event. The survivor covers
  // the union and adds two cases NONE of them caught — an IAMFullAccess grant,
  // and CreatePolicyVersion installing a wildcard document. Retiring "AWS IAM
  // Privilege Escalation" also removes a false positive: it matched
  // DetachUserPolicy too, so REVOKING AdministratorAccess raised a CRITICAL
  // "privilege escalation" — the same shape as an S3 rule that fired on making
  // a bucket private. Remediation should not page the remediator.
  "AWS IAM Policy Privilege Escalation via AttachUserPolicy": "AWS IAM Policy Privilege Escalation",
  "AWS IAM Admin Policy Attached": "AWS IAM Policy Privilege Escalation",
  "AWS IAM Privilege Escalation": "AWS IAM Policy Privilege Escalation",

  // Four BITS rules and three certutil rules fired on one download cradle. Each
  // survivor covers the union and picks up a case none of its family caught —
  // New-BitsTransfer (the PowerShell cmdlet, which only the merged BITS pattern
  // matches) and certutil -verifyctl (a download primitive the three certutil
  // rules all missed).
  "LOLBin - BITSAdmin Download": "BITSAdmin Used for Download",
  "BITS Job Used for Download/Persistence": "BITSAdmin Used for Download",
  "BITS Job Used for Download and Persistence": "BITSAdmin Used for Download",
  "LOLBin - Certutil Download": "Suspicious Certutil Usage",
  "CertUtil Used for Download or Decode": "Suspicious Certutil Usage",

  // Three Log4Shell rules and three process-injection rules fired on one event
  // each. The survivors carry the union plus the API names their families
  // missed (NtCreateThreadEx, QueueUserAPC, NtMapViewOfSection; the encoded
  // %24%7bjndi form and CVE-2021-45046).
  "Log4Shell Exploitation Attempt": "Log4Shell / Log4j Exploit Attempt",
  "Log4Shell Exploitation Attempt (CVE-2021-44228)": "Log4Shell / Log4j Exploit Attempt",
  "Process Hollowing or Injection Detected": "Fileless Malware - Process Injection",
  "Remote Thread Creation in Sensitive Process": "Fileless Malware - Process Injection",
  "AWS Root Account Login": "AWS Root Account Usage Detected",
  "AWS Root Account Login Detected": "AWS Root Account Usage Detected",

  // ── Sixteenth pass: nine pairs that fired together on 100% of their events ──
  // The multiplicity bench measures how many rules alert on ONE real attack
  // line. These nine pairs alerted twice every time — same technique, same
  // severity, different name. That is not corroboration, it is the same
  // sentence said twice, and the second copy is paid for in triage time.
  //
  // Every survivor's pattern was widened to the union first and proven a
  // superset case-by-case, so nothing the library previously matched stops
  // matching. Where the twins disagreed on OWNERSHIP, the pack that owns the
  // platform keeps the rule: the cloud pack owns GCP and AWS.
  "Accessibility Features Binary Replacement": "Accessibility Feature Hijacking (Sticky Keys)",
  "GCP Service Account Key Created": "GCP IAM Service Account Key Created",
  "GCP Firewall Rule Allowing All Traffic": "GCP Compute Firewall Rule Opened",
  "AWS EC2 Instance Launched in New Region": "Cloud Resource Created in Unusual Region",
  // The loose twin read `setcap.*CAP_NET_RAW` with no scoping, so the
  // `cap_net_raw+ep` that every packet-capture package sets on tcpdump and
  // wireshark raised a HIGH privilege-escalation alert on install day.
  "Linux Capabilities Abuse": "Linux Capabilities Abuse for Privilege Escalation",
  // Three rules, TWO OF THEM SHIPPED UNDER THE SAME NAME — which the seeder
  // resolves by renaming one to "(variant 2)". One GRANT ALL therefore raised
  // three alerts at two different severities.
  "Database User Privilege Escalation": "Database Privilege Escalation",
  "Database User Privilege Escalation (variant 2)": "Database Privilege Escalation",

  // ── Seventeenth pass: 53 names shipped more than once ─────────────────────
  // The library held 117 rule definitions under 53 names. The seeder resolves a
  // name collision two ways: it MERGES the conditions if the unioned regex still
  // passes the runtime shape gate, and otherwise renames the loser to
  // "(variant N)" and ships it as a SEPARATE ENABLED RULE. Thirty-nine merged
  // silently; fourteen split, so 34 near-identically-named rules were in the
  // library and one AS-REP roast raised FOUR alerts. The multiplicity bench
  // could not see any of it, because it only measures rules that fire on its
  // corpus and none of these had a scenario.
  //
  // Each family is now ONE rule whose pattern is the reviewed union of the
  // family, proven positive-and-negative before the others were removed.
  "AS-REP Roasting Attack (variant 2)": "AS-REP Roasting Attack",
  "AS-REP Roasting Attack (variant 3)": "AS-REP Roasting Attack",
  "AS-REP Roasting Attack (variant 4)": "AS-REP Roasting Attack",
  "Kubernetes Service Account Token Theft (variant 2)": "Kubernetes Service Account Token Theft",
  "Kubernetes Service Account Token Theft (variant 3)": "Kubernetes Service Account Token Theft",
  "Kubernetes Service Account Token Theft (variant 4)": "Kubernetes Service Account Token Theft",
  "HTTP Request Smuggling Attack (variant 2)": "HTTP Request Smuggling Attack",
  "HTTP Request Smuggling Attack (variant 3)": "HTTP Request Smuggling Attack",
  "SNMP Community String Brute Force (variant 2)": "SNMP Community String Brute Force",
  "SNMP Community String Brute Force (variant 3)": "SNMP Community String Brute Force",
  "Open Redirect Exploitation (variant 2)": "Open Redirect Exploitation",
  "Database Bulk Data Export (variant 2)": "Database Bulk Data Export",
  "Ransomware File Extension Mass Rename (variant 2)": "Ransomware File Extension Mass Rename",
  "Privileged Session Recording Disabled (variant 2)": "Privileged Session Recording Disabled",
  "AWS GuardDuty Finding - High Severity (variant 2)": "AWS GuardDuty Finding - High Severity",
  "Azure Defender for Cloud Alert (variant 2)": "Azure Defender for Cloud Alert",
  "VPN Split Tunneling Policy Violation (variant 2)": "VPN Split Tunneling Policy Violation",
  "Weak Cryptographic Algorithm in Use (variant 2)": "Weak Cryptographic Algorithm in Use",
  "GraphQL Introspection Abuse (variant 2)": "GraphQL Introspection Abuse",
  "LLM Prompt Injection Attack (variant 2)": "LLM Prompt Injection Attack",
  // Surfaced by the new scenarios: with nothing exercising kubectl exec, the
  // multiplicity bench could not see that two rules owned it.
  "Kubernetes Pod Exec Suspicious": "Kubernetes Pod Exec into Running Container",
  // Declared so the suffix sweep above reaches the rows the SEEDER named. Both
  // of these ran in every existing install under a name that appears nowhere in
  // source, so no future seed could ever have corrected them.
  "Large Outbound Data Transfer (threshold)": "Large Outbound Data Transfer",
  "AWS Root Account Login Detected (variant 2)": "AWS Root Account Usage Detected",
  "DNS Tunneling Detected (pattern match)": "DNS Tunneling Indicator",

  // Retirements from the conjunction sweep. Three pairs the sweep exposed:
  // rewriting the cross-field bridges is what made them fire on the same
  // events, and firing on the same events is what showed they were the same
  // rule wearing two names.
  "PII Data Pattern in Unencrypted Channel": "PII in Log Output",
  "AWS EC2 Instance Profile Credential Theft": "AWS EC2 Instance Metadata Service Abuse",
  "Webshell Upload Attempt": "Web Shell Upload or Access Detected",
  // Three rules for one rogue access point and two for one Defender setting.
  // Both clusters only became visible when the verdict-word rewrites brought a
  // dead rule back to life: a rule that cannot fire cannot co-fire either, so
  // the multiplicity bench had nothing to report.
  "Rogue Access Point on Corporate Network": "Rogue Wireless Access Point Detected",
  "Evil Twin Wi-Fi Attack": "Rogue Wireless Access Point Detected",
  "Antivirus Real-Time Protection Disabled": "Windows Defender Real-Time Protection Disabled",

  // ── Sixteen duplicate families, found by a library-wide multiplicity sweep ──
  // The alert-multiplicity bench measures how many rules fire on one event over
  // the 403 SCENARIOS that exist, which left 1,298 rules whose duplication
  // nothing could see. Duplication is exactly the defect that hides in an
  // unexercised rule: two rules for one signal cost nothing until the signal
  // arrives, and then they cost double.
  //
  // The reachability audit already builds a record satisfying each rule, so
  // feeding those back through the matcher measures duplication across the WHOLE
  // library. Four rules fired on one timestomping record, four on one SSTI
  // probe, four on one UEFI implant, four on one deserialization payload.
  "QR Code Phishing (Quishing) Attack": "QR Code Phishing (Quishing) Detected",
  "Quishing - QR Code Phishing Email": "QR Code Phishing (Quishing) Detected",
  "Brute Ratel C4 Red Team Activity": "Brute Ratel C4 Activity",
  "Brute Ratel C4 Post-Exploitation Activity": "Brute Ratel C4 Activity",
  "SS7 Protocol Attack": "SS7 Protocol Attack Detected",
  "Threat Intelligence Feed Hit": "Threat Intelligence Feed IOC Match",
  "BGP Hijacking/Route Injection": "BGP Route Hijacking Detected",
  "SAML Assertion Manipulation (Golden SAML)": "Golden SAML Attack Detected",
  "Process Doppelgänging Attack": "Process Doppelgänging Detected",
  "Docker Socket Abuse Detected": "Docker Socket Exposed or Mounted in Container",
  "Exploit Framework Traffic Detected": "Metasploit Framework Activity",
  "Timestamp Forgery Detected": "Timestomping Detected",
  "Timestomping / File Attribute Manipulation": "Timestomping Detected",
  "Timestomping File Metadata Modification": "Timestomping Detected",
  "Server-Side Template Injection Attack": "Server-Side Template Injection (SSTI)",
  "Server-Side Template Injection Detected": "Server-Side Template Injection (SSTI)",
  "Template Injection (SSTI) Detected": "Server-Side Template Injection (SSTI)",
  "UEFI Firmware Modification Detected": "UEFI/BIOS Firmware Modification Detected",
  "UEFI/BIOS Firmware Implant Detected": "UEFI/BIOS Firmware Modification Detected",
  "UEFI/BIOS Firmware Implant Detection": "UEFI/BIOS Firmware Modification Detected",
  "Deserialization Attack Detected": "Insecure Deserialization Exploitation",
  "Insecure Deserialization Attack": "Insecure Deserialization Exploitation",
  "Deserialization Attack in Java Application": "Insecure Deserialization Exploitation",
  "DNS Fast-Flux Infrastructure": "Fast Flux DNS Detected",
  "Print Spooler Exploitation (PrintNightmare)": "PrintNightmare Exploitation",
  "Cobalt Strike C2 Beacon Detected": "Cobalt Strike Beacon Indicator",
};

/**
 * @param rules       the raw library (OUT_OF_BOX_RULES).
 * @param isShapeSafe the engine's ReDoS shape gate (isSafeRegexShape), INJECTED
 *                    rather than imported so this module stays free of the
 *                    customParserEngine→db import chain and remains loadable
 *                    without a database (the security-regression gate and unit
 *                    tests import it that way). The seeder passes the real gate.
 */
export function resolveRuleLibrary(
  rules: SeedRule[],
  isShapeSafe: (pattern: string) => boolean = () => true,
): SeedRule[] {
  const groups = new Map<string, SeedRule[]>();
  const order: string[] = [];
  for (const r of rules) {
    if (!groups.has(r.name)) { groups.set(r.name, []); order.push(r.name); }
    groups.get(r.name)!.push(r);
  }

  const out: SeedRule[] = [];
  for (const name of order) {
    const group = groups.get(name)!;
    if (group.length === 1) { out.push(group[0]); continue; }

    const sameShape =
      group.every(r =>
        Array.isArray(r.conditions) && r.conditions.length === 1 &&
        r.conditions[0]?.operator === "regex" &&
        r.conditions[0]?.field === group[0].conditions[0]?.field &&
        r.ruleType === group[0].ruleType &&
        JSON.stringify(r.ruleLogic ?? null) === JSON.stringify(group[0].ruleLogic ?? null));

    // A merge is only valid if the UNIONED regex still passes the engine's own
    // ReDoS shape gate (isSafeRegexShape, stripping the inline flag exactly as
    // safeRegex does). Unioning several `.*`-heavy patterns can cross the gate
    // even when each input was fine — and a rejected pattern makes the merged
    // rule silently never compile, which is the very failure this whole change
    // exists to kill. When that happens, fall through to rename so each already-
    // safe pattern survives as its own rule.
    const unioned = sameShape ? unionRegexValues(group.map(r => String(r.conditions[0].value))) : "";
    const mergeable = sameShape && isShapeSafe(unioned.replace(/^\(\?[imsx]+\)/i, ""));

    if (mergeable) {
      const base = group[0];
      const merged: SeedRule = {
        ...base,
        conditions: [{
          ...base.conditions[0],
          value: unioned,
        }],
        outputSeverity: group.reduce((s, r) =>
          (SEV_RANK[r.outputSeverity] ?? 0) > (SEV_RANK[s] ?? 0) ? r.outputSeverity : s,
          base.outputSeverity),
        mitreTechniqueIds: [...new Set(group.flatMap(r => r.mitreTechniqueIds ?? []))],
        mitreTactics: [...new Set(group.flatMap(r => r.mitreTactics ?? []))],
      };
      out.push(merged);
      continue;
    }

    // Structurally different → keep all, with unique names.
    const usedNames = new Set<string>([name]);
    out.push(group[0]);
    for (let i = 1; i < group.length; i++) {
      const r = group[i];
      const typeDiffers = r.ruleType !== group[0].ruleType;
      let candidate = typeDiffers
        ? `${name} (${r.ruleType.replace(/_/g, " ")})`
        : `${name} (variant ${i + 1})`;
      // Deterministic collision break (two copies of the same differing type):
      // bump an index suffix until unique. No RNG — seeding must be reproducible.
      for (let n = 2; usedNames.has(candidate); n++) candidate = `${name} (${r.ruleType.replace(/_/g, " ")} ${n})`;
      usedNames.add(candidate);
      out.push({ ...r, name: candidate });
    }
  }
  return out;
}

/**
 * The library as it is actually seeded/refreshed: duplicate names resolved so no
 * strategy is silently dropped. All seeder code paths use THIS, never the raw
 * OUT_OF_BOX_RULES, so a duplicate added to the array in the future is recovered
 * automatically rather than lost.
 *
 * Computed LAZILY and memoized: it needs the engine's ReDoS shape gate, which
 * lives behind the db import chain, so pulling it in eagerly would make this
 * module require a database just to be imported. The gate is loaded on first
 * seed (always after the DB is up) exactly like the existing `await import("./db")`.
 */
let _resolvedCache: SeedRule[] | null = null;
async function getResolvedRules(): Promise<SeedRule[]> {
  if (_resolvedCache) return _resolvedCache;
  const { isSafeRegexShape } = await import("./customParserEngine");
  _resolvedCache = resolveRuleLibrary(OUT_OF_BOX_RULES, isSafeRegexShape);
  return _resolvedCache;
}


// ── Per-tenant content fingerprint ───────────────────────────────────────────
// Seeding used to walk EVERY tenant on EVERY boot: it fetched every
// correlation_rule of every tenant into memory, compared each against the
// built-in library, and only then decided there was nothing to do. In steady
// state that is the entire answer thrown away — and it is paid per boot, scaled
// by tenant count. The Build 52 audit database reached 68 tenants and 112,526
// rules, at which point start-up was doing six figures of comparisons to
// conclude "unchanged" (B52-TEST-001).
//
// So record what a tenant was last seeded WITH, and skip the ones that already
// match. The fingerprint covers the resolved library and the retirement map, so
// any content change invalidates every tenant at once and the full pass runs;
// an unchanged library costs one aggregate count query for the whole database.
//
// The stored rule count is the second half of the check, and it is what keeps
// this honest: a fingerprint alone would happily skip a tenant whose rules
// someone had deleted. A count mismatch — rules removed, or rules added — sends
// that tenant back through the full pass, which then stores the new count, so
// the skip re-establishes itself on the following boot rather than being lost
// for good.
let _libraryFingerprint: string | null = null;
async function libraryFingerprint(rules: SeedRule[]): Promise<string> {
  if (_libraryFingerprint) return _libraryFingerprint;
  const { createHash } = await import("crypto");
  const h = createHash("sha256");
  // Names are unique after resolveRuleLibrary, so sorting by name is a stable
  // order independent of how the packs happen to be concatenated.
  for (const r of [...rules].sort((a, b) => a.name.localeCompare(b.name))) {
    h.update(JSON.stringify([
      r.name, r.ruleType, r.conditions, r.ruleLogic, r.timeWindowMinutes,
      r.outputSeverity, r.outputCategory, r.alertTitle, r.description,
      r.mitreTactics, r.mitreTechniqueIds, r.isEnabled ?? true,
    ]));
  }
  h.update(JSON.stringify(Object.entries(RETIRED_RULE_NAMES).sort()));
  _libraryFingerprint = h.digest("hex");
  return _libraryFingerprint;
}

// ── Seed function (runs on first startup) ────────────────────────────────────

/**
 * EXSIEM-110-R04 readiness gate: true once every tenant holds A shipped
 * library — it has a row in tenant_content_seed, which seedOutOfBoxRules
 * writes last and only for tenants it completed. Until then a tenant's rule
 * cache may hold only the small packs that are seeded first, and a node that
 * reports ready would accept its events with the library not there to see them.
 *
 * A library, not THIS RELEASE's library. This used to require the current
 * fingerprint, so after any update that changed one rule every tenant was
 * "unsettled" until the seeder had rewritten all of them: every node held its
 * syslog and answered not-ready for as long as that took, and at 80 tenants it
 * took longer than the 60 s this gate waits before failing open — so every
 * restart after an update cost a full minute of held lines and a not-ready
 * node, to wait for a refresh that was never going to finish in time. A tenant
 * still on the last release's library detects with the last release's
 * library; the seeder brings it forward a few tenants at a time, and each
 * batch reaches every worker's cache within RULES_CHANGE_POLL_MS.
 *
 * Any error (table not yet created, DB hiccup) answers false;
 * ensureRulesLoaded's timeout fails open.
 */
export async function shippedRuleContentSettled(): Promise<boolean> {
  const { db } = await import("./db");
  let r: any;
  try {
    r = await db.execute(sql`
      SELECT count(*)::int AS unsettled FROM tenants t
       WHERE NOT EXISTS (SELECT 1 FROM tenant_content_seed s WHERE s.tenant_id = t.id)`);
  } catch {
    return false; // tenant_content_seed not created yet — the seeder has not run
  }
  const row = (r?.rows ?? r ?? [])[0];
  if (!row) return false;
  return Number(row.unsettled) === 0;
}

let _stopSeedAfterBatches: number | null = null;
/** Tests only: make the next pass stop after this many batches, as a restart would. null to clear. */
export function _stopSeedAfterBatchesForTest(n: number | null): void { _stopSeedAfterBatches = n; }

/** Tenants whose rules are read, compared, written and marked done together. */
export const SEED_TENANT_BATCH = Math.max(1, Math.min(50, parseInt(process.env.RULE_SEED_TENANT_BATCH ?? "5", 10) || 5));

export async function seedOutOfBoxRules(): Promise<{ seeded: number; skipped: number }> {
  const { db } = await import("./db");
  const { createChildLogger } = await import("./logger");
  const rulesLog = createChildLogger("rules");
  let seeded = 0;
  let skipped = 0;

  try {
    // Use a PostgreSQL advisory lock so only one cluster worker runs seeding
    // at a time. Lock key 15204669 (0xE7D36D, "ExSIEM") is arbitrary but fixed.
    // Session-level advisory locks bind to the CONNECTION that took them, so this
    // MUST run on a pinned client — taking it through the pooled db.execute()
    // meant the paired unlock landed on a different backend, returned false, and
    // the lock stayed held forever, hanging every later seed attempt.
    const _lockClient = await (await import("./db")).pool.connect();
    let _got: any;
    try {
      _got = await _lockClient.query("SELECT pg_try_advisory_lock($1) AS ok", [15204669]);
    } catch (e) {
      // The lock-acquisition query itself failed (statement_timeout, connection
      // reset, "remaining connection slots reserved" during a load spike).
      // Release the client BEFORE rethrowing — the outer catch only logs, so
      // without this the connection leaks from the pool permanently. On the small
      // per-worker main pool, a few such failures (this seeder runs fire-and-forget
      // on every registration) exhaust it, and every later DB query on the worker
      // then blocks for connectionTimeoutMillis and fails: the worker "hangs".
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
      rulesLog.info("[Seed] Another node holds the correlation rules seed lock — skipping this pass");
      _lockClient.release();
      return { seeded: 0, skipped: 0 };
    }

    try {
      // A tenant past this cap is not seeded with a single correlation rule, so
      // it detects NOTHING — and the only symptom is an empty alerts list that
      // looks like a quiet network. takeCapped turns that silence into a logged
      // coverage gap the operator can act on (see server/sweepCoverage.ts).
      const _seedCap = tenantSeedCap();
      const allTenants = takeCapped(
        await db.select({ id: tenants.id, name: tenants.name }).from(tenants).limit(probe(_seedCap)),
        _seedCap, "out-of-box-rules:tenants", "tenant",
      );

      if (allTenants.length === 0) {
        rulesLog.info("[Seed] No tenants found — rules will be seeded when first tenant is created");
        return { seeded: 0, skipped: 0 };
      }

      // Duplicate-name-resolved library (see resolveRuleLibrary). Every code path
      // below uses this, never the raw OUT_OF_BOX_RULES, so no strategy is dropped.
      const RESOLVED_RULES = await getResolvedRules();

      // Which tenants actually need work? One aggregate over correlation_rules
      // plus the fingerprint table answers that for the whole database, and in
      // the steady state the answer is "none" — at which point everything below
      // is skipped instead of being computed and discarded (B52-TEST-001).
      const fingerprint = await libraryFingerprint(RESOLVED_RULES);
      let tenantIds: string[] = (allTenants as Array<{ id: string; name?: string }>).map(t => t.id);
      let contentSeedUsable = true;
      try {
        await db.execute(sql`
          CREATE TABLE IF NOT EXISTS tenant_content_seed (
            tenant_id   VARCHAR PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            rule_count  INTEGER NOT NULL,
            updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
          )`);
        const counts: any = await db.execute(sql`
          SELECT tenant_id, count(*)::int AS n FROM correlation_rules GROUP BY tenant_id`);
        const actual = new Map<string, number>();
        for (const r of (counts?.rows ?? counts ?? [])) actual.set(String(r.tenant_id), Number(r.n));
        const marks: any = await db.execute(sql`
          SELECT tenant_id, fingerprint, rule_count FROM tenant_content_seed`);
        const mark = new Map<string, { fingerprint: string; rule_count: number }>();
        for (const r of (marks?.rows ?? marks ?? [])) {
          mark.set(String(r.tenant_id), { fingerprint: String(r.fingerprint), rule_count: Number(r.rule_count) });
        }
        const stale = tenantIds.filter((id) => {
          const m = mark.get(id);
          return !m || m.fingerprint !== fingerprint || m.rule_count !== (actual.get(id) ?? 0);
        });
        if (stale.length === 0) {
          rulesLog.info(`[Seed] Content already current for all ${tenantIds.length} tenant(s) — nothing to do`);
          return { seeded: 0, skipped: tenantIds.length * RESOLVED_RULES.length };
        }
        if (stale.length < tenantIds.length) {
          rulesLog.info(`[Seed] ${stale.length} of ${tenantIds.length} tenant(s) need content work; the rest are current`);
        }
        // A tenant that has never been seeded detects nothing until it is; one
        // holding an earlier release's library detects with that. First things first.
        tenantIds = [...stale.filter((id) => !mark.has(id)), ...stale.filter((id) => mark.has(id))];
      } catch (e: any) {
        // The fingerprint is an optimisation, never a gate: if it cannot be read
        // or written, fall back to processing every tenant exactly as before.
        contentSeedUsable = false;
        rulesLog.warn(`[Seed] content fingerprint unavailable (${e?.message ?? String(e)}) — processing all tenants`);
      }

      // ── Apply renames/withdrawals BEFORE anything reads existing names ───────
      // Must run first: the snapshot below decides what each tenant is "missing"
      // by name, so a row renamed after that snapshot would be inserted a second
      // time under its new name while the stale one lived on.
      //
      // This is also why the staleness check above runs BEFORE it rather than
      // after: the retirement map is part of the fingerprint, so "every tenant
      // is current" already means every retirement in it has been applied.
      // Leaving this pass ahead of the check cost ~4 statements per retirement
      // on every boot to re-discover that there was nothing left to retire.
      const retirements = Object.entries(RETIRED_RULE_NAMES);
      if (retirements.length > 0) {
        let renamed = 0, withdrawn = 0, keptTuned = 0;
        // Which retired names are in the table AT ALL? Each retirement below is
        // four or five statements, every one a scan of correlation_rules by
        // name — there is no index on name, and the table holds every tenant's
        // copy of every rule. With 833 retirements that was ~4,000 scans of the
        // whole table on every pass: 98 s measured at 110 tenants, before the
        // first tenant was touched, and growing with every tenant added. On an
        // install that has already applied them — every install, after the
        // first start on a release — all of it found nothing. Two scans answer
        // the question for the whole map; only a retirement that still has a
        // row to act on runs its statements.
        const present = new Set<string>();
        let presenceKnown = false;
        try {
          const exact: any = await db.execute(sql`
            SELECT DISTINCT name FROM correlation_rules
             WHERE name IN (SELECT jsonb_array_elements_text(${JSON.stringify(retirements.map(([n]) => n))}::jsonb))`);
          for (const r of (exact?.rows ?? exact ?? [])) present.add(String(r.name));
          const suffixedRows: any = await db.execute(sql`
            SELECT DISTINCT name FROM correlation_rules
             WHERE name ~ ${' \\((variant [0-9]+|pattern match|threshold|sequence|anomaly|correlation)( [0-9]+)?\\)$'}`);
          const retired = new Set(retirements.map(([n]) => n));
          for (const r of (suffixedRows?.rows ?? suffixedRows ?? [])) {
            const base = String(r.name).replace(/ \((variant [0-9]+|pattern match|threshold|sequence|anomaly|correlation)( [0-9]+)?\)$/, "");
            if (retired.has(base)) present.add(base);
          }
          presenceKnown = true;
        } catch (e: any) {
          // Not knowing is not a reason to skip: fall back to trying every one.
          rulesLog.warn(`[Seed] could not pre-check retired rule names (${e?.message ?? String(e)}) — applying every retirement`);
        }
        for (const [oldName, newName] of retirements) {
          if (presenceKnown && !present.has(oldName)) continue;
          try {
            // Only rows untouched since creation — a customer who tuned this rule
            // owns it now, and silently renaming or deleting their work would be
            // worse than leaving a superseded rule in place.
            const guard = sql`EXTRACT(EPOCH FROM (COALESCE(updated_at, created_at) - created_at)) <= 2`;
            if (newName === null) {
              const r: any = await db.execute(sql`
                DELETE FROM correlation_rules
                 WHERE name = ${oldName} AND ${guard}`);
              withdrawn += r?.rowCount ?? 0;
            } else {
              // Rename IN PLACE (not delete + insert) so the row id survives and
              // alerts already carrying that correlation_rule_id still resolve.
              // Skip any tenant that somehow already has the new name, so the
              // rename can never collide into a duplicate.
              const r: any = await db.execute(sql`
                UPDATE correlation_rules o
                   SET name = ${newName}, updated_at = o.created_at
                 WHERE o.name = ${oldName}
                   AND ${guard}
                   AND NOT EXISTS (
                     SELECT 1 FROM correlation_rules n
                      WHERE n.tenant_id IS NOT DISTINCT FROM o.tenant_id
                        AND n.name = ${newName})`);
              renamed += r?.rowCount ?? 0;
              // A tenant that already received the NEW name (seeded from a newer
              // build before this retirement shipped) keeps the old row: the
              // rename above refuses to collide, correctly. But that row is now a
              // pure duplicate of a rule this map declares superseded, so it is
              // withdrawn instead. Without this the orphan survives every future
              // seed and the broken definition keeps firing — which is the exact
              // failure the retirement map exists to prevent.
              const d: any = await db.execute(sql`
                DELETE FROM correlation_rules o
                 WHERE o.name = ${oldName}
                   AND ${guard}
                   AND EXISTS (
                     SELECT 1 FROM correlation_rules n
                      WHERE n.tenant_id IS NOT DISTINCT FROM o.tenant_id
                        AND n.name = ${newName})`);
              withdrawn += d?.rowCount ?? 0;
            }
            // A retirement names the rule as the SOURCE spells it — but the row in
            // the database may carry a name the SEEDER invented. resolveRuleLibrary
            // renames a colliding definition to "<name> (variant 2)" or, when the
            // ruleTypes differ, "<name> (pattern match)" / "<name> (threshold)". So
            // retiring "DNS Tunneling Detected" left "DNS Tunneling Detected
            // (pattern match)" running in every existing install: a rule that no
            // longer exists in source, that no future seed can reach, and that
            // nothing will ever fix. Two of them were found this way. The suffixed
            // forms are swept with the base name.
            const suffixed = sql`o.name ~ ${'^' + oldName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
              ' \\((variant [0-9]+|pattern match|threshold|sequence|anomaly|correlation)( [0-9]+)?\\)$'}`;
            const sfx: any = await db.execute(sql`
              DELETE FROM correlation_rules o WHERE ${suffixed} AND ${guard}`);
            withdrawn += sfx?.rowCount ?? 0;

            // Anything left under the old name is customer-tuned; report it.
            const left: any = await db.execute(sql`
              SELECT COUNT(*)::int AS n FROM correlation_rules WHERE name = ${oldName}`);
            keptTuned += (left?.rows?.[0]?.n ?? left?.[0]?.n ?? 0);
          } catch (e: any) {
            rulesLog.warn(`[Seed] retirement of "${oldName}" failed: ${e?.message ?? String(e)}`);
          }
        }
        if (renamed || withdrawn || keptTuned) {
          rulesLog.info(`[Seed] Retired built-in rules: ${renamed} renamed, ${withdrawn} withdrawn` +
            (keptTuned ? `; left ${keptTuned} customer-modified row(s) under the old name` : ""));
        }
      }

      // Top every tenant up to the FULL out-of-box ruleset. Previously this
      // skipped any tenant that already had *any* correlation rule, so a tenant
      // seeded with a small demo/integration set (≈50 rules) never received the
      // full ~1,800-rule library — the "I only see 50 rules" gap. Now we insert
      // only the rules each tenant is MISSING (matched by name): partially
      // seeded tenants are completed, fully seeded tenants are a no-op.
      // Every column the refresh below WRITES is selected here, because that pass
      // has to decide whether the row already matches. It used to select
      // `conditions` alone — so the currency test could only ever compare
      // conditions, and a change to ruleLogic, severity, alertTitle or a MITRE id
      // never reached an installation that already had the rule. Widening the
      // comparison without widening this select is worse than leaving it: the
      // eight missing fields read `undefined` on every row, nothing ever matches,
      // and the pass re-UPDATEs the whole library on every boot. That is not
      // hypothetical — it is what this change did on its first attempt, 1,297
      // rows rewritten per start with identical bytes.
      //
      // The extra columns are affordable because the fingerprint above means this
      // pass runs only when the library actually changed; steady state is still
      // one aggregate count for the whole database.
      // ── A few tenants at a time ──────────────────────────────────────────────
      // Everything below once ran for every stale tenant in one pass: all their
      // rules read into memory, compared, inserted — and only THEN was any tenant
      // marked done. At 80 tenants that is 90,000 rows held at once, more than a
      // minute of work on one core with every request on the worker waiting
      // behind it, and nothing recorded until the last statement. A restart
      // before the end — an impatient operator, a deploy, a health check that
      // gave up on a node that was not answering — lost all of it, and the next
      // start began again from nothing. With enough tenants it never finished.
      //
      // Now each batch is read, compared, written and MARKED before the next
      // begins, the event loop gets a turn between batches and inside the long
      // loops, and a restart resumes where the last one stopped.
      const staleTenantIds = tenantIds;
      let totalRefreshed = 0, totalSkippedUserEdited = 0, totalInserted = 0, tenantsToppedUp = 0;
      const turn = () => new Promise<void>((r) => setImmediate(r));
      for (let batchAt = 0; batchAt < staleTenantIds.length; batchAt += SEED_TENANT_BATCH) {
      const tenantIds = staleTenantIds.slice(batchAt, batchAt + SEED_TENANT_BATCH);
      await turn();
      let sliceAt = Date.now();
      const existing = await db
        .select({
          id: correlationRules.id,
          tenantId: correlationRules.tenantId,
          name: correlationRules.name,
          conditions: correlationRules.conditions,
          ruleLogic: correlationRules.ruleLogic,
          timeWindowMinutes: correlationRules.timeWindowMinutes,
          outputSeverity: correlationRules.outputSeverity,
          outputCategory: correlationRules.outputCategory,
          alertTitle: correlationRules.alertTitle,
          description: correlationRules.description,
          mitreTactics: correlationRules.mitreTactics,
          mitreTechniqueIds: correlationRules.mitreTechniqueIds,
          isEnabled: correlationRules.isEnabled,
          createdAt: correlationRules.createdAt,
          updatedAt: correlationRules.updatedAt,
        })
        .from(correlationRules)
        .where(inArray(correlationRules.tenantId, tenantIds));
      const existingByTenant = new Map<string, Set<string>>();
      type ExistingRow = {
        id: string; tenantId: string | null; name: string; conditions: any;
        ruleLogic: any; timeWindowMinutes: number | null; outputSeverity: string | null;
        outputCategory: string | null; alertTitle: string | null; description: string | null;
        mitreTactics: string[] | null; mitreTechniqueIds: string[] | null;
        isEnabled: boolean | null;
        createdAt: Date | null; updatedAt: Date | null;
      };
      const existingRows = existing as ExistingRow[];
      for (const r of existingRows) {
        if (!r.tenantId) continue;
        let s = existingByTenant.get(r.tenantId);
        if (!s) { s = new Set<string>(); existingByTenant.set(r.tenantId, s); }
        s.add(r.name);
      }

      // ── Refresh built-in detection logic on upgrade ──────────────────────────
      // Seeding only ever INSERTED rules the tenant was missing, so a fix to a
      // shipped rule's logic reached new installs only — every existing customer
      // kept the broken pattern forever (that is how ~30 Windows rules requiring
      // a literal "EventID" prefix, and an auth-failure rule that could not match
      // "failed to log on", stayed live in the field). Built-in rules are now
      // brought up to the current definition on startup.
      //
      // User edits are never clobbered: a rule is refreshed only when it is
      // untouched since creation (updatedAt within 2s of createdAt). Anything a
      // customer has tuned keeps its own logic, and is reported instead.
      const BUILTIN_BY_NAME = new Map(RESOLVED_RULES.map(r => [r.name, r]));
      // Key-order-INSENSITIVE, and that is the whole point. `conditions` is jsonb,
      // and Postgres stores jsonb with its own canonical key order (shortest key
      // first, then bytewise), so a row round-trips as {field, value, operator}
      // while the built-in literal in this file is {field, operator, value}. A
      // plain JSON.stringify comparison therefore reports EVERY built-in rule as
      // differing — identical regex, different key order — so this pass could
      // never conclude "already current" and re-UPDATEd all ~70,000 built-in rows
      // on every startup, writing the same bytes back each time.
      const canon = (v: any): any =>
        Array.isArray(v) ? v.map(canon)
        : (v && typeof v === "object")
          ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])]))
          : v;
      const sameConditions = (a: any, b: any) =>
        JSON.stringify(canon(a ?? null)) === JSON.stringify(canon(b ?? null));
      // The currency test must cover EVERY field the UPDATE below writes. It used
      // to read `conditions` alone, and the update has always written nine — so a
      // change that did not touch a regex could never reach an installation that
      // already had the rule. Adding `uniqueField: "user"` to a threshold rule
      // (the fix that turns "3 retrievals" into "3 distinct users") altered only
      // ruleLogic, so the row was judged already current and skipped, and the fix
      // shipped inert. The same hole silently swallowed a severity correction, a
      // MITRE id, an alertTitle or a description whenever the conditions beside
      // it happened to be unchanged — and hid itself, because a fix that DOES
      // touch conditions carries its ruleLogic across as a passenger and looks
      // like proof the mechanism works.
      //
      // Field-by-field rather than one blob comparison: `conditions` is jsonb and
      // round-trips through Postgres in canonical key order, the text columns
      // round-trip verbatim, and the two mitre columns are text[] where order is
      // meaningful. Getting this wrong in the other direction is not free — a
      // comparison that reports "differs" on identical data re-UPDATEs every
      // built-in row on every startup, which is what the canon() helper above
      // exists to prevent.
      const sameDefinition = (row: any, b: any) =>
        sameConditions(row.conditions, b.conditions)
        && sameConditions(row.ruleLogic, b.ruleLogic)
        && sameConditions(row.mitreTactics, b.mitreTactics)
        && sameConditions(row.mitreTechniqueIds, b.mitreTechniqueIds)
        && (row.timeWindowMinutes ?? null) === (b.timeWindowMinutes ?? null)
        && (row.outputSeverity ?? null) === (b.outputSeverity ?? null)
        && (row.outputCategory ?? null) === (b.outputCategory ?? null)
        && (row.alertTitle ?? null) === (b.alertTitle ?? null)
        && (row.description ?? null) === (b.description ?? null)
        // isEnabled joins the comparison because the UPDATE now writes it, and
        // invariant 854 requires those two sets to match. It also carries the
        // fix below: a rule the safety gate switched off differs from its
        // built-in here, so it is seen as out of date and rewritten.
        && (row.isEnabled ?? true) === (b.isEnabled ?? true);
      let refreshed = 0, skippedUserEdited = 0;
      for (const row of existingRows) {
        if (Date.now() - sliceAt > 12) { await turn(); sliceAt = Date.now(); }
        const builtin = BUILTIN_BY_NAME.get(row.name);
        if (!builtin) continue;                                   // user-authored rule
        if (sameDefinition(row, builtin)) continue;               // already current
        const created = row.createdAt ? new Date(row.createdAt).getTime() : 0;
        const updated = row.updatedAt ? new Date(row.updatedAt).getTime() : created;
        if (updated - created > 2000) { skippedUserEdited++; continue; } // customer-tuned — leave alone
        try {
          await db.update(correlationRules)
            .set({
              conditions: builtin.conditions,
              ruleLogic: builtin.ruleLogic,
              timeWindowMinutes: builtin.timeWindowMinutes,
              outputSeverity: builtin.outputSeverity,
              outputCategory: builtin.outputCategory,
              alertTitle: builtin.alertTitle,
              mitreTactics: builtin.mitreTactics,
              mitreTechniqueIds: builtin.mitreTechniqueIds,
              description: builtin.description,
              // A RULE THE SAFETY GATE DISABLED MUST BE ABLE TO COME BACK.
              // realtimePipeline switches off any rule whose regex the shape
              // gate refuses — correctly, because such a rule is inert while
              // still listed as enabled, which reads as coverage nobody has.
              // But nothing ever switched it back on. Fixing the pattern in a
              // later release rewrote the nine fields below and left
              // is_enabled false, so the rule stayed dead on every installation
              // that had ever received the bad version, silently and for good.
              // Observed here: an over-long pattern was shipped, the gate
              // disabled the rule, the pattern was trimmed to fit, the seeder
              // reported "Refreshed 1 rule" — and the rule still did not fire.
              //
              // Restoring the built-in's own value is safe because a rule a
              // HUMAN edited never reaches this line: the updatedAt/createdAt
              // guard above skips customer-modified rows, and the gate's
              // disable writes only is_enabled, so it does not look like an
              // edit. Built-ins that ship disabled on purpose keep that state,
              // because the value written is the built-in's, not `true`.
              //
              // RESIDUAL, stated rather than papered over: this repair rides on
              // the content fingerprint above. A boot where the library is
              // byte-identical takes the fast path and never reaches this loop,
              // so a gate-disabled rule is repaired on the next release that
              // changes ANY rule — which is the path that matters, because the
              // release that fixes the bad pattern is by definition such a
              // release. Making a disabled built-in itself mark the tenant stale
              // was considered and rejected: an administrator who deliberately
              // switches one rule off would then force a full pass on every
              // boot forever, which is the cost the fingerprint exists to
              // avoid.
              isEnabled: builtin.isEnabled ?? true,
              updatedAt: row.createdAt ?? new Date(), // keep it "untouched" for the next upgrade
            })
            .where(eq(correlationRules.id, row.id));
          refreshed++;
        } catch { /* one bad row must not abort the whole seed */ }
      }
      totalRefreshed += refreshed; totalSkippedUserEdited += skippedUserEdited;

      // ── Orphaned generated-variant rows ────────────────────────────────────
      // RETIRED_RULE_NAMES handles renames someone DECLARED. This handles the
      // ones nobody declares because nobody knows they happened.
      //
      // When two shipped rules share a name, resolveRuleLibrary either merges
      // them into one or keeps both under generated names — "X (variant 2)",
      // "X (threshold)". Which branch it takes depends on whether the UNIONED
      // regex passes the ReDoS shape gate. So the generated names are DERIVED:
      // edit one of the two patterns, the union's shape changes, the merge that
      // used to fail now succeeds, and "X (variant 2)" stops being generated.
      //
      // The row does not stop existing. It sits in every database that was ever
      // seeded, under a name no longer in the built-in map, so the refresh pass
      // above skips it as "user-authored" and it keeps its old logic forever.
      // That is exactly how it was found: flattening one nested quantifier in
      // the Tor rule made the merge succeed, and left behind a row whose regex
      // the shape gate rejects — enabled, matching nothing, invisible.
      //
      // Scoped tightly. A row is withdrawn only when its name has the generated
      // suffix shape AND the base name is still a built-in (so it is ours, not a
      // customer's "Tor Exit Node Communication (EU offices)") AND the current
      // library does not generate that name AND the row is untouched since
      // creation. Anything a customer edited is theirs and is reported instead.
      try {
        const builtinNames = new Set(RESOLVED_RULES.map(r => r.name));
        const generated = /^(.+?) \((?:variant \d+|[a-z][a-z ]*[a-z](?: \d+)?)\)$/;
        let orphaned = 0, orphanKeptTuned = 0;
        for (const row of existingRows) {
          if (builtinNames.has(row.name)) continue;         // still generated — leave it
          const m = generated.exec(row.name);
          if (!m || !builtinNames.has(m[1])) continue;      // not a variant of a rule we ship
          const created = row.createdAt ? new Date(row.createdAt).getTime() : 0;
          const updated = row.updatedAt ? new Date(row.updatedAt).getTime() : created;
          if (updated - created > 2000) { orphanKeptTuned++; continue; }
          await db.delete(correlationRules).where(eq(correlationRules.id, row.id));
          orphaned++;
        }
        if (orphaned || orphanKeptTuned) {
          rulesLog.info(`[Seed] Withdrew ${orphaned} orphaned rule variant(s) the library no longer generates` +
            (orphanKeptTuned ? `; left ${orphanKeptTuned} customer-modified variant(s) in place` : ""));
        }
      } catch (e: any) {
        rulesLog.warn(`[Seed] orphaned-variant sweep failed: ${e?.message ?? String(e)}`);
      }

      const ruleValues = tenantIds.flatMap((tenantId) => {
        const tenant = { id: tenantId };
        const have = existingByTenant.get(tenant.id) ?? new Set<string>();
        const seen = new Set<string>(); // belt-and-braces: RESOLVED_RULES is already unique-by-name
        const out: any[] = [];
        for (const rule of RESOLVED_RULES) {
          if (have.has(rule.name) || seen.has(rule.name)) continue;
          seen.add(rule.name);
          out.push({
            tenantId: tenant.id,
            name: rule.name,
            description: rule.description,
            isEnabled: rule.isEnabled ?? true,
            ruleType: rule.ruleType,
            conditions: rule.conditions,
            ruleLogic: rule.ruleLogic,
            timeWindowMinutes: rule.timeWindowMinutes,
            outputSeverity: rule.outputSeverity,
            outputCategory: rule.outputCategory,
            alertTitle: rule.alertTitle,
            mitreTactics: rule.mitreTactics,
            mitreTechniqueIds: rule.mitreTechniqueIds,
          });
        }
        return out;
      });
      skipped += tenantIds.length * RESOLVED_RULES.length - ruleValues.length;

      if (ruleValues.length > 0) {
        // Chunk so each INSERT statement stays a sane size on a big top-up.
        const CHUNK = 1000;
        for (let i = 0; i < ruleValues.length; i += CHUNK) {
          await db.insert(correlationRules).values(ruleValues.slice(i, i + CHUNK)).onConflictDoNothing();
        }
        seeded += ruleValues.length;
        totalInserted += ruleValues.length;
        tenantsToppedUp += new Set(ruleValues.map((r: any) => r.tenantId)).size;
      }

      // Record what each processed tenant now holds, so the next boot can skip
      // it. Written LAST and only for tenants this pass actually completed — a
      // mark written before the work would let a failure mid-pass be remembered
      // as success and never retried.
      if (contentSeedUsable && tenantIds.length > 0) {
        try {
          const finalCounts: any = await db.execute(sql`
            SELECT tenant_id, count(*)::int AS n FROM correlation_rules
             WHERE tenant_id IN (${sql.join(tenantIds.map((id) => sql`${id}`), sql`, `)})
             GROUP BY tenant_id`);
          const now = new Map<string, number>();
          for (const r of (finalCounts?.rows ?? finalCounts ?? [])) now.set(String(r.tenant_id), Number(r.n));
          for (const id of tenantIds) {
            await db.execute(sql`
              INSERT INTO tenant_content_seed (tenant_id, fingerprint, rule_count, updated_at)
              VALUES (${id}, ${fingerprint}, ${now.get(id) ?? 0}, NOW())
              ON CONFLICT (tenant_id) DO UPDATE
                SET fingerprint = EXCLUDED.fingerprint,
                    rule_count  = EXCLUDED.rule_count,
                    updated_at  = NOW()`);
          }
        } catch (e: any) {
          // Failing to record the mark costs a redundant pass next boot, nothing more.
          rulesLog.warn(`[Seed] could not record content fingerprint: ${e?.message ?? String(e)}`);
        }
      }
      // What a restart in the middle of a pass looks like, for the gate that
      // checks the batches before it are kept.
      if (_stopSeedAfterBatches !== null && batchAt / SEED_TENANT_BATCH + 1 >= _stopSeedAfterBatches) throw new Error("the seed pass was stopped part-way (test)");
      if (staleTenantIds.length > SEED_TENANT_BATCH) {
        const done = Math.min(batchAt + SEED_TENANT_BATCH, staleTenantIds.length);
        if (done === staleTenantIds.length || (done / SEED_TENANT_BATCH) % 5 === 0) rulesLog.info(`[Seed] ${done} of ${staleTenantIds.length} tenant(s) done`);
      }
      }   // ← the batch
      if (totalRefreshed > 0 || totalSkippedUserEdited > 0) {
        const refreshed = totalRefreshed;   // every batch's, under the name the security pin (864) brackets the refresh block with
        rulesLog.info(`[Seed] Refreshed ${refreshed} built-in rule(s) to current detection logic` +
          (totalSkippedUserEdited > 0 ? `; left ${totalSkippedUserEdited} customer-modified rule(s) untouched` : ""));
      }
      if (totalInserted > 0) rulesLog.info(`[Seed] Seeded/topped-up ${totalInserted} correlation rules across ${tenantsToppedUp} tenant(s)`);
    } finally {
      try {
        await _lockClient.query("SELECT pg_advisory_unlock($1)", [15204669]);
      } finally {
        _lockClient.release();
      }
    }
  } catch (err: any) {
    rulesLog.error(`[Seed] Failed to seed rules: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }

  return { seeded, skipped };
}


// ── Log Parsers (re-exported from logParsers.ts — 30 formats) ────────────────

export { parseLogLine, parseLogFile, PARSER_REGISTRY } from "./logParsers";
export type { NormalizedLog } from "./logParsers";

export { OUT_OF_BOX_RULES };
