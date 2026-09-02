/**
 * ExSIEM Cloud Security Detection Rules v1.0.0
 *
 * 50+ cloud-specific detection rules for AWS CloudTrail, Azure AD, and GCP Audit Logs.
 * Each rule follows the correlationRules schema and is keyed by sigmaId for idempotent seeding.
 *
 * #StumpIndustriesLLC;)
 */

import { randomUUID } from "crypto";
import { db } from "./db";
import { correlationRules } from "@shared/schema";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("cloud-detection-rules");

// ── Type definitions ─────────────────────────────────────────────────────────

interface CloudRule {
  name: string;
  description: string;
  outputCategory: string;
  outputSeverity: "critical" | "high" | "medium" | "low";
  conditions: Array<{ field: string; operator: string; value: string }>;
  ruleLogic: {
    type: string;
    source: "aws" | "azure" | "gcp";
    sigmaId: string;
    threshold?: number;
    groupBy?: string;
  };
  ruleType: "threshold" | "pattern_match" | "sequence" | "aggregation";
  timeWindowMinutes: number;
  mitreTactics: string[];
  mitreTechniqueIds: string[];
  alertTitle: string;
  // Default true. Set false for rules whose discriminating signal isn't present in
  // the parser's normalized output (needs raw body / an unverifiable operationName),
  // so they don't masquerade as active coverage while silently never firing.
  enabled?: boolean;
}

// ── AWS Rules (25) ───────────────────────────────────────────────────────────

const AWS_RULES: CloudRule[] = [
  // 1. AWS Root Account Used — WITHDRAWN, folded into the out-of-box library.
  // It duplicated "AWS Root Account Usage Detected" exactly: one root API call
  // raised both at CRITICAL, and the multiplicity bench showed the pair firing
  // together on 100% of their joint events. The survivor's regex is a strict
  // SUPERSET (same four principal shapes plus `root … (console|API) … (login|
  // call)`), and the only thing this one added was `source contains
  // amazonaws.com`, which can only ever NARROW — a CloudTrail record whose
  // parsed source is not that string was missed here and is caught there. So
  // nothing detected before is lost; one of two identical criticals is.
  // 2. AWS IAM User Created
  {
    name: "AWS IAM User Created (Cloud Audit)",
    description: "Detects creation of a new IAM user which may indicate unauthorized account setup",
    outputCategory: "Identity",
    outputSeverity: "medium",
    conditions: [
      { field: "message", operator: "contains", value: "CreateUser" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-002", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136.003"],
    alertTitle: "AWS IAM User Created",
  },
  // 3. AWS IAM Policy Attached
  {
    name: "AWS IAM Policy Attached",
    description: "Detects attachment of IAM policies which may grant elevated privileges",
    outputCategory: "Privilege Escalation",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "AttachUserPolicy" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
      // The description says "may grant elevated privileges" but nothing tested
      // for elevation, so attaching ReadOnlyAccess to a new hire raised a HIGH.
      // Policy attachment is routine onboarding; the PRIVILEGE is the incident.
      { field: "message", operator: "regex", value: "(?i)(AdministratorAccess|PowerUserAccess|IAMFullAccess|\\w{0,20}FullAccess|\"Action\"\\s*:\\s*\"\\*\")" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-003", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
    alertTitle: "AWS IAM Policy Attached",
  },
  // 4. AWS Security Group Modified
  {
    name: "AWS Security Group Modified",
    description: "Detects modifications to EC2 security group rules which may expose services",
    outputCategory: "Network",
    outputSeverity: "medium",
    conditions: [
      { field: "message", operator: "contains", value: "AuthorizeSecurityGroupIngress" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-004", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.007"],
    alertTitle: "AWS Security Group Rule Modified",
  },
  // 5. AWS S3 Bucket Made Public
  {
    name: "AWS S3 Bucket ACL Changed (Cloud Audit)",
    description: "An S3 bucket ACL or policy was changed to grant public access. The grantee is what makes it an incident, so the grant itself must be present.",
    outputCategory: "Data Exposure",
    outputSeverity: "critical",
    conditions: [
      { field: "message", operator: "contains", value: "PutBucketAcl" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
      // The rule promised "Made Public" but tested only for the API CALL, so
      // TIGHTENING a bucket — PutBucketAcl setting private — raised a CRITICAL
      // "S3 Bucket Made Public". Remediating an exposure paged the person doing
      // the remediating. The public grantee is the whole claim, so require it.
      { field: "message", operator: "regex", value: "(?i)(AllUsers|AuthenticatedUsers|\"Principal\"\\s*:\\s*\"\\*\"|public-read|public-read-write)" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-005", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
    alertTitle: "AWS S3 Bucket Made Public",
  },
  // 6. AWS CloudTrail Logging Disabled
  {
    name: "AWS CloudTrail StopLogging (Cloud Audit)",
    description: "Detects disabling of CloudTrail logging — a critical defense evasion technique",
    outputCategory: "Defense Evasion",
    outputSeverity: "critical",
    conditions: [
      { field: "message", operator: "contains", value: "StopLogging" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-006", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.008"],
    alertTitle: "AWS CloudTrail Logging Disabled",
  },
  // 7. AWS GuardDuty Finding Generated
  {
    name: "AWS GuardDuty Finding Generated",
    description: "Detects a medium-severity AWS GuardDuty finding (severity 4-6); severity 7+ is owned by 'AWS GuardDuty Finding - High Severity'",
    outputCategory: "Threat Intelligence",
    outputSeverity: "medium",
    conditions: [
      // GuardDuty events are normalized with source="guardduty" (both parser
      // variants); the compact message carries neither "GuardDuty" nor "finding".
      { field: "source", operator: "equals", value: "guardduty" },
      // …and that was the ENTIRE rule, at high. GuardDuty emits low-severity
      // findings continuously — an unprotected port being probed from the
      // internet is severity 2 and happens to every public address all day — so
      // this raised a high alert on background noise. The parsers map severity
      // onto level (>=7 error, 4-6 warn, <4 info), so the bands can be split
      // cleanly: this rule owns the MIDDLE band and "AWS GuardDuty Finding -
      // High Severity" owns >=7. No finding fires both.
      { field: "level", operator: "equals", value: "warn" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-007", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1526"],
    alertTitle: "AWS GuardDuty Finding Detected",
  },
  // 8. AWS Config Rule Compliance Changed
  {
    name: "AWS Config Rule Compliance Changed",
    description: "Detects when an AWS Config rule compliance state changes to non-compliant",
    outputCategory: "Configuration",
    outputSeverity: "medium",
    conditions: [
      // AWS Config compliance is parsed by parseAWSConfigJson: source="aws-config",
      // message "[AWS Config] rule=… NON_COMPLIANT …" — not a CloudTrail eventName.
      { field: "source", operator: "equals", value: "aws-config" },
      { field: "message", operator: "contains", value: "NON_COMPLIANT" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-008", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
    alertTitle: "AWS Config Rule Non-Compliance",
  },
  // 9. AWS EC2 Security Group Port 22 Opened
  {
    name: "AWS EC2 Security Group Port 22 Opened",
    description: "Detects security group rules that open SSH port 22 to the internet (0.0.0.0/0)",
    outputCategory: "Network",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "AuthorizeSecurityGroupIngress" },
      // `contains "22"` matched the digits ANYWHERE in the CloudTrail record —
      // an account id like 122334455667, an instance id, a timestamp. A benign
      // rule opening 443 to 10.0.0.0/8 from account …22… raised a HIGH "SSH Port
      // 22 Opened to Internet". The port has to be read as a PORT.
      { field: "message", operator: "regex", value: "(?i)((from|to)Port\"?\\s*[:=]\\s*\"?22\\b|\\bport\\s*(22)\\b|:22\\b)" },
      // …and "to the internet", which the rule's own name and description claim
      // but nothing tested for: a scoped SSH grant to the office VPN range is
      // routine administration, not an incident.
      { field: "message", operator: "regex", value: "(?i)(0\\.0\\.0\\.0/0|::/0)" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-009", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.007"],
    alertTitle: "AWS SSH Port 22 Opened to Internet",
  },
  // 10. AWS KMS Key Deleted
  {
    name: "AWS KMS Key Deleted",
    description: "Detects scheduled deletion of KMS keys which could cause permanent data loss",
    outputCategory: "Data Protection",
    outputSeverity: "critical",
    conditions: [
      { field: "message", operator: "contains", value: "ScheduleKeyDeletion" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-010", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
    alertTitle: "AWS KMS Encryption Key Scheduled for Deletion",
  },
  // 11. AWS Lambda Function Created
  {
    name: "AWS Lambda Function Created",
    description: "Detects creation of Lambda functions which may be used for persistence or execution",
    outputCategory: "Execution",
    outputSeverity: "low",
    conditions: [
      { field: "message", operator: "contains", value: "CreateFunction" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-011", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
    alertTitle: "AWS Lambda Function Created",
  },
  // 12. AWS RDS Snapshot Made Public
  {
    name: "AWS RDS Snapshot Made Public",
    description: "Detects RDS database snapshots made publicly accessible, exposing sensitive data",
    outputCategory: "Data Exposure",
    outputSeverity: "critical",
    conditions: [
      // Aurora is the production default and emits the CLUSTER variant, which no
      // rule covered at all.
      { field: "message", operator: "regex", value: "(?i)ModifyDB(?:Cluster)?SnapshotAttribute" },
      // `contains "restore"` alone matched the whole event class. The restore
      // attribute is edited to grant AND to revoke, under one eventName, so this
      // critical alert fired identically on making a snapshot public, on putting
      // it back private — paging the responder for the remediation itself — and
      // on sharing it with a single named partner account, which is not public.
      // "all" is the AWS token that means public; `valuesToAdd` is what separates
      // the grant from the revoke, and the rule never looked at either.
      //
      // Positive `message` conditions search the parser summary AND the raw line
      // (buildLowerCache), so these accept both renderings — the `key=value`
      // marker and the raw CloudTrail JSON — rather than depending on either.
      { field: "message", operator: "regex", value: "(?i)attributeName[\"'\\s:=]{0,4}\"?restore\\b" },
      { field: "message", operator: "regex", value: "(?i)valuesToAdd[\"'\\s:=\\[]{0,4}\"?all\\b" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-012", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
    alertTitle: "AWS RDS Snapshot Made Public",
  },
  // 12b. AWS RDS Snapshot Shared With Another Account
  //
  // Requiring "all" on cloud-aws-012 above is what makes that rule mean what its
  // name says — but a snapshot shared with ONE named account used to trip it, so
  // narrowing it would have DROPPED that coverage entirely rather than correcting
  // it. Cross-account snapshot sharing is the same T1537 exfiltration path with a
  // narrower blast radius and a legitimate use (partner/analytics accounts), so it
  // is its own rule at "high" rather than a critical page.
  {
    name: "AWS RDS Snapshot Shared With Another Account",
    description: "Detects an RDS or Aurora snapshot whose restore attribute is granted to another AWS account — cross-account database exfiltration when the account is not a known partner",
    outputCategory: "Data Exposure",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)ModifyDB(?:Cluster)?SnapshotAttribute" },
      { field: "message", operator: "regex", value: "(?i)attributeName[\"'\\s:=]{0,4}\"?restore\\b" },
      // A 12-digit AWS account id, not the literal "all" — that is the public
      // case and belongs to cloud-aws-012, which pages at critical.
      { field: "message", operator: "regex", value: "(?i)valuesToAdd[\"'\\s:=\\[]{0,4}\"?[0-9]{12}\\b" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-012b", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
    alertTitle: "AWS RDS Snapshot Shared With Another Account",
  },
  // 13. AWS VPC Flow Logs Disabled
  {
    name: "AWS VPC Flow Logs Disabled",
    description: "Detects deletion or disabling of VPC Flow Logs, removing network visibility",
    outputCategory: "Defense Evasion",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "DeleteFlowLogs" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-013", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.008"],
    alertTitle: "AWS VPC Flow Logs Disabled",
  },
  // 14. AWS Failed Console Login
  {
    name: "AWS Failed Console Login",
    description: "Detects failed AWS Management Console login attempts",
    outputCategory: "Authentication",
    outputSeverity: "medium",
    conditions: [
      // Was two `contains` conditions — "ConsoleLogin" AND "FAILED" — which
      // failed twice over. CloudTrail writes {"ConsoleLogin":"Failure"}; the
      // literal "FAILED" appears only in the OPTIONAL errorMessage field, so a
      // canonical console-login failure matched neither rule. And two `contains`
      // conditions are ANDed while each searches the whole record, so they could
      // be satisfied by different parts of one event. One regex, on the shape
      // CloudTrail actually emits.
      { field: "message", operator: "regex", value: "(?i)(ConsoleLogin[\"'\\s:]{0,6}(Failure|Fail\\b)|\"ConsoleLogin\"[^\\n]{0,20}\"Failure\"|ConsoleLogin[^\\n]{0,120}errorMessage[^\\n]{0,40}(Failed|Invalid|Denied)|signin\\.amazonaws\\.com[^\\n]{0,160}ConsoleLogin[^\\n]{0,120}Failure)" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-014", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
    alertTitle: "AWS Console Login Failure",
  },
  // 15. AWS Multiple Failed Console Logins
  {
    name: "AWS Multiple Failed Console Logins",
    description: "Detects multiple failed AWS console login attempts indicating brute force",
    outputCategory: "Brute Force",
    outputSeverity: "high",
    conditions: [
      // Was two `contains` conditions — "ConsoleLogin" AND "FAILED" — which
      // failed twice over. CloudTrail writes {"ConsoleLogin":"Failure"}; the
      // literal "FAILED" appears only in the OPTIONAL errorMessage field, so a
      // canonical console-login failure matched neither rule. And two `contains`
      // conditions are ANDed while each searches the whole record, so they could
      // be satisfied by different parts of one event. One regex, on the shape
      // CloudTrail actually emits.
      { field: "message", operator: "regex", value: "(?i)(ConsoleLogin[\"'\\s:]{0,6}(Failure|Fail\\b)|\"ConsoleLogin\"[^\\n]{0,20}\"Failure\"|ConsoleLogin[^\\n]{0,120}errorMessage[^\\n]{0,40}(Failed|Invalid|Denied)|signin\\.amazonaws\\.com[^\\n]{0,160}ConsoleLogin[^\\n]{0,120}Failure)" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-015", threshold: 5, groupBy: "sourceIp" },
    ruleType: "threshold",
    timeWindowMinutes: 10,
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110.001"],
    alertTitle: "AWS Console Brute Force Detected",
  },
  // 16. AWS Access Key Created
  {
    name: "AWS Access Key Created",
    description: "Detects creation of IAM access keys which may be used for programmatic access",
    outputCategory: "Identity",
    outputSeverity: "medium",
    conditions: [
      { field: "message", operator: "contains", value: "CreateAccessKey" },
      // The root case belongs to the out-of-box root-specific rule; without this
      // a single root key creation alerted from two packs at once.
      { field: "message", operator: "not_contains", value: ":root" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-016", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1098.001"],
    alertTitle: "AWS IAM Access Key Created",
  },
  // 17. AWS EC2 Instance Launched in New Region
  // 18. AWS S3 Bucket Deletion
  {
    name: "AWS S3 Bucket Deletion",
    description: "Detects deletion of S3 buckets which may indicate data destruction",
    outputCategory: "Data Protection",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "DeleteBucket" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-018", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
    alertTitle: "AWS S3 Bucket Deleted",
  },
  // 19. AWS Unauthorized API Call
  {
    name: "AWS Unauthorized API Call",
    description: "Detects AWS API calls that return AccessDenied or UnauthorizedOperation errors",
    outputCategory: "Authentication",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "AccessDenied" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-019", threshold: 10, groupBy: "sourceIp" },
    ruleType: "threshold",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1526"],
    alertTitle: "AWS Unauthorized API Calls Detected",
  },
  // 20. AWS Console Login Without MFA
  {
    name: "AWS Console Login Without MFA",
    description: "Detects successful AWS console logins where MFA was not used",
    outputCategory: "Authentication",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "ConsoleLogin" },
      // parseCloudTrail appends a compact ` MFA:No` token only on a SUCCESSFUL console
      // login with additionalEventData.MFAUsed==="No" (the raw MFAUsed field never
      // reached the normalized message). `message` is a cached field, so this is the
      // O(1), case-insensitive, ReDoS-free path — cheaper than the old (dead) regex.
      { field: "message", operator: "contains", value: "MFA:No" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-020", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
    alertTitle: "AWS Console Login Without MFA",
  },
  // 21. AWS Route53 Zone Created
  {
    name: "AWS Route53 Zone Created",
    description: "Detects creation of Route53 hosted zones which may indicate DNS hijacking preparation",
    outputCategory: "Network",
    outputSeverity: "low",
    conditions: [
      { field: "message", operator: "contains", value: "CreateHostedZone" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-021", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0011"],
    mitreTechniqueIds: ["T1584.002"],
    alertTitle: "AWS Route53 Hosted Zone Created",
  },
  // 22. AWS CloudFormation Stack Deleted
  {
    name: "AWS CloudFormation Stack Deleted",
    description: "Detects deletion of CloudFormation stacks which may remove infrastructure or erase evidence",
    outputCategory: "Configuration",
    outputSeverity: "medium",
    conditions: [
      { field: "message", operator: "contains", value: "DeleteStack" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-022", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
    alertTitle: "AWS CloudFormation Stack Deleted",
  },
  // 23. AWS IAM Role Assumed by External Account
  {
    name: "AWS IAM Role Assumed by External Account",
    description: "Detects cross-account role assumption which may indicate external account access",
    outputCategory: "Privilege Escalation",
    outputSeverity: "critical",
    conditions: [
      { field: "message", operator: "contains", value: "AssumeRole" },
      // sts.amazonaws.com is the eventSource → normalized `source`, not the message.
      { field: "source", operator: "contains", value: "sts.amazonaws.com" },
      // The name promises "by External Account" but nothing tested for externality,
      // so EVERY AssumeRole fired this CRITICAL rule — including the routine
      // same-account CI deploy role, which is one of the highest-volume events in
      // any AWS estate (100/100 benign, measured by tools/bench-false-positives.ts).
      // A flat rule cannot compare the caller's account id to the org's own, but it
      // CAN require the markers that only appear on genuine cross-account or
      // root-principal assumption: `externalId` is the actual third-party trust
      // mechanism, and a root ARN is alertable regardless of account.
      { field: "message", operator: "regex", value: "(?i)(\"externalId\"|\"type\"\\s*:\\s*\"Root\"|arn:aws:iam::\\d{12}:root)" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-023", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
    alertTitle: "AWS Cross-Account Role Assumption",
  },
  // 24. AWS Secrets Manager Secret Accessed
  {
    name: "AWS Secrets Manager GetSecretValue (Cloud Audit)",
    description: "Detects retrieval of secrets from AWS Secrets Manager which may indicate credential theft",
    outputCategory: "Credential Access",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "GetSecretValue" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-024", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1555"],
    alertTitle: "AWS Secrets Manager Secret Retrieved",
  },
  // 25. AWS ECS Cluster Deleted
  {
    name: "AWS ECS Cluster Deleted",
    description: "Detects deletion of ECS clusters which may represent destructive impact activity",
    outputCategory: "Impact",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "DeleteCluster" },
      { field: "source", operator: "contains", value: "amazonaws.com" },
    ],
    ruleLogic: { type: "cloud", source: "aws", sigmaId: "cloud-aws-025", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
    alertTitle: "AWS ECS Cluster Deleted",
  },
];

// ── Azure Rules (15) ─────────────────────────────────────────────────────────

const AZURE_RULES: CloudRule[] = [
  // 26. Azure AD Privileged Role Assigned
  {
    name: "Azure AD Privileged Role Assigned",
    description: "Detects assignment of privileged Azure AD roles such as Global Admin or Security Admin",
    outputCategory: "Privilege Escalation",
    outputSeverity: "critical",
    conditions: [
      // Global / Company / Privileged Role Administrator moved OUT, to the
      // specific rule "Azure Global Administrator Role Assigned". Both are
      // pattern rules and both fired on one Entra role assignment, so a Global
      // Admin grant raised two alerts saying different things about one event.
      // The specific rule carries the better title for the worst case; this one
      // keeps the rest of the privileged set.
      // Azure `source` is a resourceId or "azure" — never "AzureActiveDirectory".
      // Match the operationName via `action` (parser sets action=operationName).
      { field: "action", operator: "contains", value: "Add member to role" },
      // The rule had ONE condition — `action contains "Add member to role"` —
      // and no test that the role is PRIVILEGED. Adding somebody to Message
      // Center Reader or Reports Reader paged at CRITICAL. The role list is the
      // set Entra ID itself treats as privileged; note `Company Administrator`,
      // which is the directory's internal name for Global Administrator and the
      // spelling that actually appears in the audit record.
      { field: "message", operator: "regex", value: "(?i)((Privileged Authentication|Security|Exchange|SharePoint|User|Application|Cloud Application|Conditional Access|Intune|Hybrid Identity|Domain Name|Authentication|Billing|Helpdesk)\\s+Administrator|Global Reader|Directory Writers|Application Developer|Partner Tier[12] Support)" },
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-001", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
    alertTitle: "Azure AD Privileged Role Assigned",
  },
  // 27. Azure AD MFA Disabled for User
  {
    name: "Azure AD MFA Disabled for User",
    description: "Detects when MFA is disabled for an Azure AD user account, weakening authentication",
    outputCategory: "Authentication",
    outputSeverity: "high",
    conditions: [
      // Real AAD audit op is "Disable Strong Authentication" (with space).
      { field: "action", operator: "contains", value: "Disable Strong Authentication" },
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-002", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1556"],
    alertTitle: "Azure AD MFA Disabled",
  },
  // 28. Azure AD Suspicious Sign-In Detected
  {
    name: "Azure AD Suspicious Sign-In Detected",
    description: "Detects Azure AD sign-in events flagged as risky by Microsoft's identity protection",
    outputCategory: "Authentication",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "riskState" },
      { field: "source", operator: "contains", value: "azure" },
      // WAS "AzureActiveDirectory"/"AzureActivity" — those are Log Analytics TABLE
      // names, not values any parser writes to `source`: parseAzureAD emits
      // "azure-ad" and parseAzureLog emits "azure". evaluateCondition reads
      // log[field] with no fallback to message, so this condition could never be
      // true. Each of these rules is disabled for a DIFFERENT, recorded reason
      // about its message condition — so the source bug was a second, unrecorded
      // trap: fixing the recorded reason and re-enabling would still have
      // produced a rule that silently never fired.
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-003", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
    alertTitle: "Azure AD Risky Sign-In Detected",
    // Disabled: riskState lives in a nested sign-in property the compact message/action drops.
    enabled: false,
  },
  // 29. Azure AD User Account Created
  {
    name: "Azure AD User Account Created",
    description: "Detects creation of new Azure AD user accounts",
    outputCategory: "Identity",
    outputSeverity: "low",
    conditions: [
      { field: "action", operator: "contains", value: "Add user" },
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-004", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1136.003"],
    alertTitle: "Azure AD User Account Created",
  },
  // 30. Azure AD Global Admin Added
  {
    name: "Azure AD Global Admin Added",
    description: "Detects addition of a user to the Global Administrator role in Azure AD",
    outputCategory: "Privilege Escalation",
    outputSeverity: "critical",
    conditions: [
      { field: "message", operator: "contains", value: "Global Administrator" },
      { field: "source", operator: "contains", value: "azure" },
      // WAS "AzureActiveDirectory"/"AzureActivity" — those are Log Analytics TABLE
      // names, not values any parser writes to `source`: parseAzureAD emits
      // "azure-ad" and parseAzureLog emits "azure". evaluateCondition reads
      // log[field] with no fallback to message, so this condition could never be
      // true. Each of these rules is disabled for a DIFFERENT, recorded reason
      // about its message condition — so the source bug was a second, unrecorded
      // trap: fixing the recorded reason and re-enabling would still have
      // produced a rule that silently never fired.
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-005", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
    alertTitle: "Azure AD Global Administrator Added",
    // Disabled: the "Global Administrator" role name lives in properties.targetResources,
    // not operationName — can't distinguish from any other role add.
    enabled: false,
  },
  // 31. Azure Resource Group Deleted
  {
    name: "Azure Resource Group Deleted",
    description: "Detects deletion of Azure resource groups which removes all contained resources",
    outputCategory: "Impact",
    outputSeverity: "high",
    conditions: [
      // Real ARM op is Microsoft.Resources/subscriptions/resourceGroups/delete.
      { field: "action", operator: "contains", value: "resourceGroups/delete" },
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-006", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
    alertTitle: "Azure Resource Group Deleted",
  },
  // 32. Azure Key Vault Key Deleted
  {
    name: "Azure Key Vault Key Deleted",
    description: "Detects deletion or purge of keys, secrets or certificates from Azure Key Vault",
    outputCategory: "Data Protection",
    outputSeverity: "critical",
    conditions: [
      // `contains "KeyDelete"` covered one of the six destructive operations the
      // description already claimed ("keys or secrets"), and missed SecretDelete
      // outright. Purge is the irreversible one — it destroys soft-deleted
      // material past recovery — so it belongs here more than Delete does.
      { field: "action", operator: "regex", value: "(?i)^(?:key|secret|certificate)(?:delete|purge)$" },
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-007", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
    alertTitle: "Azure Key Vault Key Deleted",
  },
  // 33. Azure Firewall Policy Modified
  {
    name: "Azure Firewall Policy Modified",
    description: "Detects modifications to Azure Firewall policies which may expose resources",
    outputCategory: "Network",
    outputSeverity: "medium",
    conditions: [
      { field: "action", operator: "contains", value: "firewallPolicies" },
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-008", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.007"],
    alertTitle: "Azure Firewall Policy Modified",
  },
  // 34. Azure Audit Log Cleared
  {
    name: "Azure Audit Log Cleared",
    description: "Detects clearing or deletion of Azure audit logs, a defense evasion technique",
    outputCategory: "Defense Evasion",
    outputSeverity: "critical",
    conditions: [
      { field: "message", operator: "contains", value: "Delete ActivityLog" },
      { field: "source", operator: "contains", value: "azure" },
      // WAS "AzureActiveDirectory"/"AzureActivity" — those are Log Analytics TABLE
      // names, not values any parser writes to `source`: parseAzureAD emits
      // "azure-ad" and parseAzureLog emits "azure". evaluateCondition reads
      // log[field] with no fallback to message, so this condition could never be
      // true. Each of these rules is disabled for a DIFFERENT, recorded reason
      // about its message condition — so the source bug was a second, unrecorded
      // trap: fixing the recorded reason and re-enabling would still have
      // produced a rule that silently never fired.
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-009", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1070"],
    alertTitle: "Azure Audit Log Cleared",
    // Disabled: Azure Activity Logs are immutable (no delete API) — no such operationName.
    enabled: false,
  },
  // 35. Azure VM Disk Snapshot Exported
  {
    name: "Azure VM Disk Snapshot Exported",
    description: "Detects export of Azure VM disk snapshots which may exfiltrate data",
    outputCategory: "Data Exposure",
    outputSeverity: "high",
    conditions: [
      // Export = the SAS-generation op (…/snapshots/beginGetAccess/action); bare
      // "snapshot" also matched routine snapshot creation (false positives).
      { field: "action", operator: "contains", value: "snapshots/beginGetAccess" },
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-010", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 10,
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1537"],
    alertTitle: "Azure VM Disk Snapshot Exported",
  },
  // 36. Azure AD Password Reset for Admin
  {
    name: "Azure AD Password Reset for Admin",
    description: "Detects password reset events targeting administrator accounts in Azure AD",
    outputCategory: "Credential Access",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "Reset user password" },
      { field: "source", operator: "contains", value: "azure" },
      // WAS "AzureActiveDirectory"/"AzureActivity" — those are Log Analytics TABLE
      // names, not values any parser writes to `source`: parseAzureAD emits
      // "azure-ad" and parseAzureLog emits "azure". evaluateCondition reads
      // log[field] with no fallback to message, so this condition could never be
      // true. Each of these rules is disabled for a DIFFERENT, recorded reason
      // about its message condition — so the source bug was a second, unrecorded
      // trap: fixing the recorded reason and re-enabling would still have
      // produced a rule that silently never fired.
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-011", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1098"],
    alertTitle: "Azure AD Admin Password Reset",
    // Disabled: real operationName varies and the "for Admin" scoping is a dropped
    // nested property — would fire on every password reset.
    enabled: false,
  },
  // 37. Azure Storage Container Made Public
  {
    name: "Azure Storage Container Made Public",
    description: "Detects Azure Blob storage containers changed to public access level",
    outputCategory: "Data Exposure",
    outputSeverity: "critical",
    conditions: [
      // StorageBlobLogs data-plane op is SetContainerACL (contains is case-insensitive).
      { field: "action", operator: "contains", value: "SetContainerACL" },
      // The rule had ONE condition — `action contains "SetContainerACL"` — and no
      // test that the ACL became public. Setting a container to `off` is the
      // HARDENING action and it raised a CRITICAL, which is the same inversion
      // that made `securityContext.privileged=false` alert. The name promises
      // "Made Public"; this is the check that keeps that promise.
      { field: "message", operator: "regex", value: "(?i)(publicAccess|x-ms-blob-public-access|publicaccesslevel)[\"'\\s:=]{0,4}\"?(container|blob)\\b|\"?(container|blob)\"?\\s*(public|anonymous)\\s*(read|access)|anonymous[\\s_-]?(read|access)[\\s_-]?(enabled|allowed)" },
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-012", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
    alertTitle: "Azure Storage Container Made Public",
  },
  // 38. Azure Activity Log Alert Deleted
  {
    name: "Azure Activity Log Alert Deleted",
    description: "Detects deletion of Azure Monitor activity log alerts, removing security monitoring",
    outputCategory: "Defense Evasion",
    outputSeverity: "high",
    conditions: [
      // Real ARM op is Microsoft.Insights/activityLogAlerts/delete.
      { field: "action", operator: "contains", value: "activityLogAlerts/delete" },
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-013", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562"],
    alertTitle: "Azure Activity Log Alert Deleted",
  },
  // 39. Azure AD Sign-In from Unfamiliar Location
  {
    name: "Azure AD Sign-In from Unfamiliar Location",
    description: "Detects Azure AD sign-ins from locations not previously seen for the user",
    outputCategory: "Anomaly",
    outputSeverity: "medium",
    conditions: [
      { field: "message", operator: "contains", value: "unfamiliarFeatures" },
      { field: "source", operator: "contains", value: "azure" },
      // WAS "AzureActiveDirectory"/"AzureActivity" — those are Log Analytics TABLE
      // names, not values any parser writes to `source`: parseAzureAD emits
      // "azure-ad" and parseAzureLog emits "azure". evaluateCondition reads
      // log[field] with no fallback to message, so this condition could never be
      // true. Each of these rules is disabled for a DIFFERENT, recorded reason
      // about its message condition — so the source bug was a second, unrecorded
      // trap: fixing the recorded reason and re-enabling would still have
      // produced a rule that silently never fired.
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-014", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1078.004"],
    alertTitle: "Azure AD Sign-In from Unfamiliar Location",
    // Disabled: unfamiliarFeatures is a nested risk-detection property the compact message drops.
    enabled: false,
  },
  // 40. Azure Subscription Transfer
  {
    name: "Azure Subscription Transfer",
    description: "Detects transfer of Azure subscription ownership, a critical privilege escalation",
    outputCategory: "Privilege Escalation",
    outputSeverity: "critical",
    conditions: [
      { field: "message", operator: "contains", value: "transferSubscription" },
      { field: "source", operator: "contains", value: "azure" },
      // WAS "AzureActiveDirectory"/"AzureActivity" — those are Log Analytics TABLE
      // names, not values any parser writes to `source`: parseAzureAD emits
      // "azure-ad" and parseAzureLog emits "azure". evaluateCondition reads
      // log[field] with no fallback to message, so this condition could never be
      // true. Each of these rules is disabled for a DIFFERENT, recorded reason
      // about its message condition — so the source bug was a second, unrecorded
      // trap: fixing the recorded reason and re-enabling would still have
      // produced a rule that silently never fired.
    ],
    ruleLogic: { type: "cloud", source: "azure", sigmaId: "cloud-azure-015", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
    alertTitle: "Azure Subscription Transfer Initiated",
    // Disabled: no single "transferSubscription" operationName is emitted for ownership transfer.
    enabled: false,
  },
];

// ── GCP Rules (10) ───────────────────────────────────────────────────────────

const GCP_RULES: CloudRule[] = [
  // 41. GCP IAM Service Account Key Created
  {
    name: "GCP IAM Service Account Key Created",
    description: "Detects creation of GCP service account keys which enable programmatic access",
    outputCategory: "Identity",
    outputSeverity: "medium",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(CreateServiceAccountKey|google\\.iam\\.admin[^\\n]{0,80}CreateServiceAccount|serviceAccountKeys\\.create|gcp[^\\n]{0,30}service[^\\n]{0,10}account[^\\n]{0,10}key[^\\n]{0,20}creat)" },
      // `contains "googleapis.com"` looked right and was not. A GCP audit record
      // that omits `serviceName` — which plenty do — parses with source "gcp",
      // not the API hostname, so this condition silently switched the rule off
      // for exactly those lines. Found by folding two firewall rules together:
      // the one being retired had no source condition, and it was the only
      // reason a real 0.0.0.0/0 ingress rule was being caught at all.
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-001", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1098.001"],
    alertTitle: "GCP Service Account Key Created",
  },
  // 42. GCP Cloud Storage Bucket Made Public
  {
    name: "GCP Cloud Storage Bucket Made Public",
    description: "Detects GCP Cloud Storage buckets made publicly accessible via allUsers binding",
    outputCategory: "Data Exposure",
    outputSeverity: "critical",
    conditions: [
      // GCP DOES NOT EMIT `storage.setIamPolicy`. A bucket IAM change is logged
      // by Cloud Storage as methodName `storage.setIamPermissions` — so this
      // rule, shipped at CRITICAL, could not fire on the event it is named for.
      // Verified against the real audit shape: a line carrying
      // request.policy.bindings[].members = ["allUsers"] parses to the message
      // "storage.setIamPermissions  allUsers", which the old condition missed
      // on its first token while the second matched.
      //
      // All three spellings are accepted rather than swapping one for another:
      // the resource-manager and IAM services log setIamPolicy against buckets
      // in some paths, and being right about which is which is not worth a
      // critical detection.
      { field: "message", operator: "regex", value: "(?i)storage\\.(?:setIamPermissions|setIamPolicy|buckets\\.setIamPolicy)" },
      { field: "message", operator: "contains", value: "allUsers" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-002", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
    alertTitle: "GCP Storage Bucket Made Public",
  },
  // 43. GCP Audit Log Disabled
  {
    name: "GCP Audit Log Disabled",
    description: "Detects disabling of GCP audit logging, a critical defense evasion technique",
    outputCategory: "Defense Evasion",
    outputSeverity: "critical",
    conditions: [
      { field: "message", operator: "contains", value: "SetIamPolicy" },
      { field: "message", operator: "contains", value: "auditLogConfigs" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-003", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.008"],
    alertTitle: "GCP Audit Logging Disabled",
  },
  // 44. GCP Organization Policy Modified
  {
    name: "GCP Organization Policy Modified",
    description: "Detects modifications to GCP organization policies which may weaken security controls",
    outputCategory: "Privilege Escalation",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "SetOrgPolicy" },
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-004", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
    alertTitle: "GCP Organization Policy Modified",
  },
  // 45. GCP Compute Firewall Rule Opened
  {
    name: "GCP Compute Firewall Rule Opened",
    description: "Detects GCP Compute Engine firewall rules that allow broad ingress access",
    outputCategory: "Network",
    outputSeverity: "high",
    conditions: [
      // "Opened" was doing no work: the condition was `contains
      // compute.firewalls.insert`, so creating ANY firewall rule raised a HIGH —
      // including one correctly scoped to the office range. A rule is only opened
      // if it is open to somewhere.
      { field: "message", operator: "regex", value: "(?i)((compute\\.)?firewalls\\.(insert|patch)[^\\n]{0,400}(0\\.0\\.0\\.0/0|::/0)|(0\\.0\\.0\\.0/0|::/0)[^\\n]{0,300}(firewalls\\.(insert|patch)|IPProtocol|direction[^\\n]{0,20}INGRESS)|sourceRanges[^\\n]{0,40}(0\\.0\\.0\\.0/0|::/0))" },
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-005", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1562.007"],
    alertTitle: "GCP Firewall Rule Opened",
  },
  // 46. GCP IAM Custom Role Created
  {
    name: "GCP IAM Custom Role Created",
    description: "Detects creation of custom IAM roles in GCP which may grant unexpected permissions",
    outputCategory: "Privilege Escalation",
    outputSeverity: "medium",
    conditions: [
      // GCP IAM custom-role creation is logged with the RPC-style methodName
      // `google.iam.admin.v1.CreateRole` (surfaced into message). "iam.roles.create"
      // is the IAM *permission* string (lives in authorizationInfo, never surfaced),
      // so the old token could never match — match the RPC verb "CreateRole" instead.
      { field: "message", operator: "contains", value: "CreateRole" },
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-006", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1098.003"],
    alertTitle: "GCP Custom IAM Role Created",
  },
  // 47. GCP KMS CryptoKey Destroyed
  {
    name: "GCP KMS CryptoKey Destroyed",
    description: "Detects destruction of GCP KMS crypto key versions causing permanent data loss",
    outputCategory: "Data Protection",
    outputSeverity: "critical",
    conditions: [
      { field: "message", operator: "contains", value: "DestroyCryptoKeyVersion" },
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-007", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
    alertTitle: "GCP KMS CryptoKey Version Destroyed",
  },
  // 48. GCP Project Deletion Initiated
  {
    name: "GCP Project Deletion Initiated",
    description: "Detects initiation of GCP project deletion which removes all project resources",
    outputCategory: "Impact",
    outputSeverity: "critical",
    conditions: [
      // Cloud Resource Manager logs project deletion with the RPC methodName
      // `…resourcemanager.v3.Projects.DeleteProject` (v1: `DeleteProject`) — surfaced
      // into message. "resourcemanager.projects.delete" is the *permission* string,
      // never present in methodName, so the old token was inert. Match "DeleteProject".
      { field: "message", operator: "contains", value: "DeleteProject" },
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-008", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1485"],
    alertTitle: "GCP Project Deletion Initiated",
  },
  // 49. GCP Service Account Impersonation
  {
    name: "GCP GenerateAccessToken Impersonation (Cloud Audit)",
    description: "Detects service account token creation for impersonation, a privilege escalation technique",
    outputCategory: "Privilege Escalation",
    outputSeverity: "high",
    conditions: [
      { field: "message", operator: "contains", value: "GenerateAccessToken" },
      { field: "source", operator: "regex", value: "(?i)(googleapis\\.com|^gcp$|google.?cloud)" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-009", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
    alertTitle: "GCP Service Account Impersonation",
  },
  // 50. GCP BigQuery Dataset Made Public
  {
    name: "GCP BigQuery Dataset Made Public",
    description: "Detects GCP BigQuery datasets made publicly accessible, exposing potentially sensitive data",
    outputCategory: "Data Exposure",
    outputSeverity: "critical",
    conditions: [
      // BigQuery dataset IAM changes are logged with the RPC methodName
      // `google.cloud.bigquery.v2.DatasetService.SetIamPolicy` — it never contains the
      // permission string "bigquery.datasets.setIamPolicy", so that token was inert.
      // Scope to BigQuery via source=serviceName (bigquery.googleapis.com) and keep the
      // real discriminator: the "allUsers" grant marker parseGCPAuditLog surfaces from
      // the request body. Together they fire only on a dataset opened to the public.
      { field: "source", operator: "contains", value: "bigquery.googleapis.com" },
      { field: "message", operator: "contains", value: "allUsers" },
    ],
    ruleLogic: { type: "cloud", source: "gcp", sigmaId: "cloud-gcp-010", threshold: 1 },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1530"],
    alertTitle: "GCP BigQuery Dataset Made Public",
  },
];

// ── All cloud rules combined ────────────────────────────────────────────────

// Exported so the rule library's size is introspectable without a database.
// tests/rule-ledger-baseline-freshness.test.ts bounds the checked-in
// verification baseline by what the library actually defines: five releases of
// duplicate-collision work retired 51 rules and nobody regenerated the
// baseline, and nothing noticed because the only gate that reads it needs a
// seeded Postgres. A rule has to be in the library to be seeded, so the library
// is the bound — and counting it must not itself require the database.
export const ALL_CLOUD_RULES: CloudRule[] = [...AWS_RULES, ...AZURE_RULES, ...GCP_RULES];

// ── Seed function ────────────────────────────────────────────────────────────

export async function seedCloudDetectionRules(
  tenantId: string
): Promise<{ inserted: number; skipped: number }> {
  let inserted = 0;
  let skipped = 0;

  // Advisory lock, matching the three sibling seeders — outOfBoxRules (15204669),
  // outOfBoxAgentRules (15204670) and outOfBoxPlaybooks (15204671). This one had
  // none, and it is the only unguarded member of the set.
  //
  // The dedup below is a read-then-insert: SELECT the sigmaIds this tenant
  // already has, insert the difference. Two workers running it concurrently both
  // read before either commits, both compute the same "missing" set, and both
  // insert it. `onConflictDoNothing()` cannot save that — `correlation_rules`
  // has exactly one unique index, the primary key on `id`, and every row is
  // built with a fresh `randomUUID()`, so the conflict target can never collide.
  // The clause is decorative.
  //
  // routes.ts fans this out across every tenant at boot on EVERY worker, so an
  // N-worker cluster duplicates all 50 cloud rules per tenant. Duplicate
  // correlation rules are duplicate ALERTS: one S3-made-public event raising N
  // identical offenses, during exactly the cloud-compromise scenarios these
  // rules exist to catch.
  //
  // Session-level advisory locks bind to the CONNECTION that took them, so this
  // MUST run on a pinned client — taking it through the pooled db.execute()
  // would land the paired unlock on a different backend and leak the lock.
  const _lockClient = await (await import("./db")).pool.connect();
  let _got: any;
  try {
    _got = await _lockClient.query("SELECT pg_try_advisory_lock($1) AS ok", [15204672]);
  } catch (e) {
    // Release before rethrowing, or a statement timeout here leaks the client
    // permanently; this runs fire-and-forget per tenant on every boot, so a few
    // leaks exhaust the per-worker pool and every later query on it hangs.
    _lockClient.release();
    throw e;
  }
  if (!_got.rows[0]?.ok) {
    // Another worker is already seeding. Seeding is idempotent, so SKIP rather
    // than block — blocking could wait on a leaked lock forever.
    _lockClient.release();
    return { inserted: 0, skipped: 0 };
  }

  try {
  // ── Collapse duplicates an unlocked boot already created ─────────────────
  // The advisory lock above stops NEW duplication; it does nothing for installs
  // that already ran unlocked. Those carry N copies of every cloud rule, and a
  // duplicate detection rule is a duplicate ALERT — one S3-made-public event
  // raising N identical offenses. Shipping only the lock would leave every
  // affected install permanently noisy.
  //
  // Grouped by sigmaId, which is the shipped rule's identity; keep the OLDEST
  // row (it is the one whose id any offense or tuning already references) and
  // withdraw the rest. Same safety rule the self-heal below uses: only rows
  // UNTOUCHED since creation (updated_at within 2s of created_at) are removed,
  // so a customer-tuned copy is never destroyed — it is left in place, and the
  // count is logged rather than silently skipped.
  try {
    const res: any = await db.execute(sql`
      DELETE FROM correlation_rules c USING (
        SELECT id, ROW_NUMBER() OVER (
          PARTITION BY rule_logic->>'sigmaId'
          ORDER BY created_at ASC NULLS LAST, id
        ) AS rn
        FROM correlation_rules
        WHERE tenant_id = ${tenantId}
          AND rule_logic->>'sigmaId' IS NOT NULL
          AND COALESCE(updated_at, created_at) - created_at <= interval '2 seconds'
      ) d
      WHERE c.id = d.id AND d.rn > 1
      RETURNING c.id
    `);
    const removed = (res?.rows ?? res ?? []).length;
    if (removed > 0) {
      log.warn(`Withdrew ${removed} duplicate cloud rule row(s) left by an unlocked seed — each was firing a redundant alert`, { tenantId, removed });
    }
  } catch (e: any) {
    // Non-fatal: seeding below is still correct, the install just stays noisy.
    log.warn("Duplicate cloud-rule collapse failed", { tenantId, error: e?.message ?? String(e) });
  }

  // Batch dedup check: one JSONB query for all sigmaIds (N queries → 1)
  const allSigmaIds = ALL_CLOUD_RULES.map(r => r.ruleLogic.sigmaId).filter(Boolean);
  // Drizzle's sql template doesn't serialize JS arrays as PG arrays —
  // build the array literal ourselves and cast.
  const allSigmaIdsLit = '{' + allSigmaIds.map((s: string) => `"${s.replace(/"/g, '\\"')}"`).join(',') + '}';
  // NO `.catch(() => [])` here, deliberately. This SELECT is the ONLY thing
  // preventing a re-insert: an empty result means "this tenant has none of these
  // rules yet". Swallowing a failure therefore does not degrade gracefully — it
  // asserts the opposite of what is known and duplicates all 50 rules. A
  // connection reset, a statement timeout, or a future sigmaId containing a
  // comma or brace (which would malform the hand-built array literal below) all
  // reach that path. Letting it throw aborts the seed instead, which is the
  // recoverable outcome: the next boot retries and nothing was written.
  const existingRows = allSigmaIds.length > 0
    ? await db.execute(sql`
        SELECT rule_logic->>'sigmaId' AS sigma_id
        FROM correlation_rules
        WHERE tenant_id = ${tenantId}
          AND rule_logic->>'sigmaId' = ANY(${allSigmaIdsLit}::text[])
      `).then((r: any) => r.rows ?? [])
    : [];
  const existingSigmaIds = new Set(existingRows.map((r: any) => r.sigma_id));

  const newRules = ALL_CLOUD_RULES.filter(r => !existingSigmaIds.has(r.ruleLogic.sigmaId));
  skipped = ALL_CLOUD_RULES.length - newRules.length;

  if (newRules.length > 0) {
    try {
      await db.insert(correlationRules).values(
        newRules.map(rule => ({
          id: randomUUID(),
          tenantId,
          name: rule.name,
          description: rule.description,
          isEnabled: rule.enabled ?? true,
          ruleType: rule.ruleType,
          conditions: rule.conditions,
          ruleLogic: rule.ruleLogic,
          timeWindowMinutes: rule.timeWindowMinutes,
          outputSeverity: rule.outputSeverity,
          outputCategory: rule.outputCategory,
          alertTitle: rule.alertTitle,
          mitreTactics: rule.mitreTactics,
          mitreTechniqueIds: rule.mitreTechniqueIds,
        }))
      ).onConflictDoNothing();
      inserted = newRules.length;
    } catch (err: any) {
      log.warn("Failed to batch-insert cloud detection rules", { error: err.message });
    }
  }

  // ── Refresh built-in cloud rules on upgrade ────────────────────────────────
  // Seeding was INSERT-only, keyed on sigmaId, so a fix to a shipped cloud rule's
  // conditions reached NEW installs only — every existing customer kept the broken
  // logic forever. That is the identical defect already fixed for the main library
  // in outOfBoxRules.seedOutOfBoxRules, and it is how a critical AWS rule whose
  // name promised "External Account" — but which fired on EVERY AssumeRole,
  // including routine same-account CI deploys — would have stayed live in the field
  // after being repaired in source.
  //
  // Same safety rule as the main library: only rows UNTOUCHED since creation
  // (updatedAt within 2s of createdAt) are refreshed, so customer-tuned rules keep
  // their own logic.
  try {
    let refreshed = 0;
    for (const rule of ALL_CLOUD_RULES) {
      if (!rule.ruleLogic?.sigmaId) continue;
      const res: any = await db.execute(sql`
        UPDATE correlation_rules
           SET conditions = ${JSON.stringify(rule.conditions)}::jsonb,
               is_enabled = ${rule.enabled ?? true},
               output_severity = ${rule.outputSeverity},
               description = ${rule.description},
               -- The NAME is refreshed too. Five cloud rules shipped under names
               -- the main library also uses, so an existing install has two rows
               -- with the SAME title and one event produced two indistinguishable
               -- alerts. The source names are now suffixed "(Cloud Audit)"; without
               -- carrying that through the refresh, only fresh installs would ever
               -- see the disambiguated title.
               name = ${rule.name},
               updated_at = created_at
         WHERE tenant_id = ${tenantId}
           AND rule_logic->>'sigmaId' = ${rule.ruleLogic.sigmaId}
           -- Compared as JSONB, not as text, and covering every column the SET
           -- above writes. Both halves were wrong and they cancelled into a
           -- silent write amplifier.
           --
           -- conditions::text is Postgres's own rendering: spaces after the
           -- colons and jsonb's canonical key order (shortest key first, then
           -- bytewise), so a row comes back as {"field": …, "value": …,
           -- "operator": …}. JSON.stringify emits neither the spaces nor that
           -- order. The two therefore ALWAYS differed, and every cloud rule was
           -- re-UPDATEd on every boot with identical content — 49 rows here,
           -- multiplied by tenant count in the field. Casting the parameter to
           -- jsonb makes the comparison semantic and key-order-independent,
           -- which is the same problem the main library's canon() helper solves
           -- in TypeScript.
           --
           -- And the guard listed only conditions and name while the SET writes
           -- five columns, so a change to is_enabled, output_severity or
           -- description could never reach an install that already had the rule
           -- unless a condition happened to change beside it. That is invariant
           -- 854's rule, applied to the seeder it was not written against.
           AND (conditions IS DISTINCT FROM ${JSON.stringify(rule.conditions)}::jsonb
                OR name IS DISTINCT FROM ${rule.name}
                OR is_enabled IS DISTINCT FROM ${rule.enabled ?? true}
                OR output_severity IS DISTINCT FROM ${rule.outputSeverity}
                OR description IS DISTINCT FROM ${rule.description})
           AND EXTRACT(EPOCH FROM (COALESCE(updated_at, created_at) - created_at)) <= 2
      `);
      refreshed += res?.rowCount ?? 0;
    }
    if (refreshed > 0) log.info("Refreshed built-in cloud rules to current logic", { tenantId, refreshed });
  } catch (err: any) {
    log.warn("Cloud rule refresh failed", { error: err?.message });
  }

  // Self-heal already-seeded rows still carrying the dead source guards
  // (`source contains "CloudTrail"/"GCPAudit"`), which the parsers never emit —
  // every such rule was inert. This is idempotent (after the first repair the dead
  // tokens are gone) and scoped to cloud rules still on the broken value, so a
  // user-customized rule (which wouldn't contain the dead token) is left untouched.
  try {
    const healed: any = await db.execute(sql`
      UPDATE correlation_rules
      SET conditions = replace(replace(conditions::text,
            '"CloudTrail"', '"amazonaws.com"'),
            '"GCPAudit"', '"googleapis.com"')::jsonb
      WHERE tenant_id = ${tenantId}
        AND rule_logic->>'type' = 'cloud'
        AND (conditions::text LIKE '%"CloudTrail"%' OR conditions::text LIKE '%"GCPAudit"%')
    `);
    const healedCount = healed?.rowCount ?? 0;
    if (healedCount > 0) log.info("Repaired dead cloud rule source guards", { tenantId, healed: healedCount });
  } catch (err: any) {
    log.warn("Cloud rule source-guard self-heal failed", { error: err?.message });
  }

  // Azure rules can't be repaired by a token swap — the dead `source contains "Azure…"`
  // guard must be DROPPED and the condition switched to `action`, and 6 rules are
  // disabled (unverifiable operationName / needs raw body). Replace the whole
  // conditions array + isEnabled for already-seeded Azure rows still carrying a dead
  // Azure source token (a user-customized row wouldn't contain it, so it's untouched).
  try {
    for (const rule of ALL_CLOUD_RULES) {
      if (rule.ruleLogic.source !== "azure") continue;
      await db.execute(sql`
        UPDATE correlation_rules
        SET conditions = ${JSON.stringify(rule.conditions)}::jsonb,
            is_enabled = ${rule.enabled ?? true}
        WHERE tenant_id = ${tenantId}
          AND rule_logic->>'sigmaId' = ${rule.ruleLogic.sigmaId}
          AND conditions::text ~ '"Azure(ActiveDirectory|Activity|KeyVault|Storage)"'
      `).catch(() => {});
    }
  } catch (err: any) {
    log.warn("Azure cloud rule self-heal failed", { error: err?.message });
  }

    log.info("Cloud detection rules seeded", { tenantId, inserted, skipped });
    return { inserted, skipped };
  } finally {
    // Paired with the pg_try_advisory_lock above, on the SAME pinned client.
    await _lockClient.query("SELECT pg_advisory_unlock($1)", [15204672]).catch(() => {});
    _lockClient.release();
  }
}
