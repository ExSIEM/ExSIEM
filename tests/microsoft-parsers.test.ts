/**
 * Microsoft parser audit — runs every major Microsoft parser against a
 * realistic input shape and asserts the security-critical fields are
 * captured. Surfaces parsers that match but drop the user / IP / action /
 * hash fields detection rules need.
 *
 * Each test case lists the parser name we EXPECT to handle the input,
 * plus the field assertions every Microsoft event should satisfy. Pass
 * means: right parser, fields populated, IOCs surfaced where applicable.
 *
 * Run:  npx tsx tests/microsoft-parsers.test.ts
 */

if (!process.env.DATABASE_URL) {
  process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
}
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0;
let failed = 0;
const failures: string[] = [];

function ok(cond: any, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function section(name: string): void {
  console.log(`\n── ${name} ──`);
}

async function main(): Promise<void> {
  const { parseLogLine } = await import("../server/logParsers");

  console.log("\n═══════════════════════════════════════════════════");
  console.log("  Microsoft parser audit — security field capture");
  console.log("═══════════════════════════════════════════════════");

  // ── Azure AD / Entra ID Sign-In ────────────────────────────────────────────
  section("Azure AD / Entra ID Sign-In (bare Graph shape)");
  {
    const r = parseLogLine(JSON.stringify({
      createdDateTime: "2024-06-04T10:00:00Z",
      userPrincipalName: "alice@corp.com",
      appDisplayName: "Office 365",
      clientAppUsed: "Browser",
      status: { errorCode: 50126, failureReason: "Invalid username or password" },
      ipAddress: "203.0.113.50",
    }));
    ok(r.parserUsed === "azure-ad", `parserUsed=azure-ad (got ${r.parserUsed})`);
    ok(r.user === "alice@corp.com", `user=alice@corp.com`);
    ok(r.sourceIp === "203.0.113.50", `sourceIp=203.0.113.50`);
    ok(r.level === "warn", `failed sign-in → level=warn`);
    ok(r.category === "authentication", `category=authentication`);
  }

  // ── Azure AD / Entra ID Sign-In (Azure Monitor properties wrapper) ─────────
  section("Azure AD Sign-In (properties wrapper from Event Hub export)");
  {
    const r = parseLogLine(JSON.stringify({
      time: "2024-06-04T10:00:00Z",
      properties: {
        signInIdentifier: "bob@corp.com",
        userPrincipalName: "bob@corp.com",
        appDisplayName: "Salesforce",
        clientAppUsed: "Browser",
        status: { errorCode: 0 },
        ipAddress: "203.0.113.51",
      },
    }));
    ok(r.parserUsed === "azure-ad", `parserUsed=azure-ad (got ${r.parserUsed})`);
    ok(r.user === "bob@corp.com", `properties.userPrincipalName → user`);
    ok(r.sourceIp === "203.0.113.51", `properties.ipAddress → sourceIp`);
    ok(r.level === "info", `errorCode=0 → level=info`);
  }

  // ── CloudTrail-style Azure Activity Log ────────────────────────────────────
  section("Azure Activity Log (resource subscription path)");
  {
    const r = parseLogLine(JSON.stringify({
      resourceId: "/subscriptions/abc/resourceGroups/rg-soc/providers/Microsoft.Storage/storageAccounts/sa1",
      time: "2024-06-04T10:00:00Z",
      operationName: "Microsoft.Storage/storageAccounts/listKeys/action",
      resultType: "Success",
      callerIpAddress: "203.0.113.60",
      identity: { claims: { name: "alice@corp.com" } },
      properties: { tenantId: "tnt-uuid" },
    }));
    ok(r.parserUsed === "azure", `parserUsed=azure (got ${r.parserUsed})`);
    ok(r.sourceIp === "203.0.113.60", `callerIpAddress → sourceIp`);
    ok((r.message ?? "").includes("listKeys"), `operationName surfaced`);
  }

  // ── Office 365 / M365 audit ────────────────────────────────────────────────
  section("Office 365 / M365 Audit Activity");
  {
    const r = parseLogLine(JSON.stringify({
      CreationTime: "2024-06-04T10:00:00Z",
      Operation: "UserLoggedIn",
      Workload: "AzureActiveDirectory",
      UserId: "alice@corp.com",
      ClientIP: "203.0.113.70",
      ResultStatus: "Succeeded",
    }));
    ok((r.parserUsed ?? "").includes("365") || (r.parserUsed ?? "").includes("office") || r.parserUsed === "m365",
       `parserUsed indicates M365 (got ${r.parserUsed})`);
    ok(r.user === "alice@corp.com", `UserId → user`);
    ok(r.sourceIp === "203.0.113.70", `ClientIP → sourceIp`);
    ok(r.action === "UserLoggedIn" || (r.message ?? "").includes("UserLoggedIn"),
       `Operation surfaced as action or in message`);
  }

  // ── Microsoft Defender for Endpoint alert ─────────────────────────────────
  section("Microsoft Defender for Endpoint alert");
  {
    const r = parseLogLine(JSON.stringify({
      id: "ra:1234",
      title: "Suspicious PowerShell command",
      severity: "High",
      createdDateTime: "2024-06-04T10:00:00Z",
      detectionSource: "WindowsDefenderAtp",
      evidence: [
        { entityType: "File", sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { entityType: "Process", ipAddress: "10.0.0.5", accountName: "alice" },
      ],
    }));
    ok((r.parserUsed ?? "").toLowerCase().includes("defender") || (r.parserUsed ?? "").toLowerCase().includes("mde"),
       `parserUsed indicates MDE/Defender (got ${r.parserUsed})`);
    ok(r.level === "error" || r.level === "warn", `High severity → error/warn (got ${r.level})`);
    ok(r.iocs?.some(i => i.includes("e3b0c44")), `sha256 surfaced as IOC`);
  }

  // ── Windows Event Log (security event 4625 — failed login) ────────────────
  section("Windows Event Log — Security 4625 (failed logon)");
  {
    const r = parseLogLine(
      "Event ID 4625 (audit failure) An account failed to log on. Account Name: alice TargetUserName: alice Source Network Address: 203.0.113.80 LogonType: 3"
    );
    ok((r.parserUsed ?? "").toLowerCase().includes("windows") || (r.parserUsed ?? "").toLowerCase().includes("evtx") || (r.parserUsed ?? "") === "wineventlog",
       `parserUsed indicates Windows Event (got ${r.parserUsed})`);
    ok(r.user === "alice" || (r.message ?? "").includes("alice"), `user captured`);
    ok(r.sourceIp === "203.0.113.80" || (r.message ?? "").includes("203.0.113.80"),
       `Source Network Address captured`);
    ok(r.level === "warn" || r.level === "error", `failed logon → warn/error`);
  }

  // ── Sysmon process create ──────────────────────────────────────────────────
  section("Sysmon EventID 1 — Process Create");
  {
    const r = parseLogLine(`<Event><EventID>1</EventID><Provider Name="Microsoft-Windows-Sysmon"/><TimeCreated SystemTime="2024-06-04T10:00:00Z"/><Computer>WS01</Computer><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data><Data Name="CommandLine">cmd /c whoami</Data><Data Name="User">CORP\\alice</Data><Data Name="Hashes">SHA256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</Data></Event>`);
    ok(r.parserUsed === "sysmon", `parserUsed=sysmon (got ${r.parserUsed})`);
    ok(r.action === "process_create", `action=process_create`);
    ok((r.application ?? "").includes("cmd.exe"), `image → application`);
    ok(r.iocs?.some(i => i.startsWith("sha256:e3b0c44")), `hash surfaced as IOC`);
  }

  // ── IIS web access log ─────────────────────────────────────────────────────
  // Standard IIS W3C Extended format:
  //   date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken
  section("IIS web access log (W3C Extended)");
  {
    const r = parseLogLine(
      "2024-06-04 10:00:00 10.0.0.5 GET /admin - 443 alice 203.0.113.90 Mozilla/5.0 401 0 0 245"
    );
    ok(r.parserUsed === "iis", `parserUsed=iis (got ${r.parserUsed})`);
    ok(r.level === "warn", `HTTP 401 → warn`);
    ok((r.message ?? "").includes("/admin"), `URI captured`);
  }

  // ── Exchange message tracking log ──────────────────────────────────────────
  section("Exchange message-tracking log");
  {
    const r = parseLogLine(JSON.stringify({
      SenderAddress: "attacker@evil.com",
      RecipientAddress: "alice@corp.com",
      Subject: "Urgent: wire transfer",
      Status: "Delivered",
      Received: "2024-06-04T10:00:00Z",
      MessageTraceId: "msg-123",
      FromIP: "203.0.113.99",
    }));
    ok((r.parserUsed ?? "") === "messagetrace" || (r.parserUsed ?? "") === "exchange",
       `parserUsed=messagetrace/exchange (got ${r.parserUsed})`);
    ok(r.sourceIp === "203.0.113.99" || (r.message ?? "").includes("203.0.113.99"),
       `FromIP captured`);
    ok((r.message ?? "").includes("wire transfer") || (r.message ?? "").includes("Urgent"),
       `Subject in message`);
  }

  // ── MSSQL audit ────────────────────────────────────────────────────────────
  section("MSSQL audit log");
  {
    const r = parseLogLine(
      `2024-06-04 10:00:00 LOGIN_FAILED \\\\SQL01 alice 203.0.113.110 Login failed for user 'alice'. Reason: Password did not match`
    );
    ok((r.parserUsed ?? "").includes("mssql") || (r.parserUsed ?? "").includes("sqlserver"),
       `parserUsed=mssql (got ${r.parserUsed})`);
    ok(r.level === "warn" || r.level === "error", `LOGIN_FAILED → warn/error`);
  }

  // ── Microsoft Intune (Graph beta / deviceManagement audit) ────────────────
  section("Microsoft Intune device compliance");
  {
    const r = parseLogLine(JSON.stringify({
      device_id: "dev-abc-123",
      compliance_state: "noncompliant",
      enrollment_type: "userEnrollment",
      intune_version: "2406.2.0",
      policy_name: "Corporate baseline",
      timestamp: "2024-06-04T10:00:00Z",
      user: "alice@corp.com",
    }));
    ok((r.parserUsed ?? "").toLowerCase().includes("intune"),
       `parserUsed contains intune (got ${r.parserUsed})`);
    ok(r.level === "error", `noncompliant → error`);
  }

  // ── Microsoft NPS (Windows NPS to JSON via NXLog / Cribl) ─────────────────
  section("Microsoft NPS RADIUS authentication");
  {
    const r = parseLogLine(JSON.stringify({
      user: "NPS-alice@corp.com",
      nas_ip: "10.0.0.2",
      policy: "VPN-Users",
      result: "Access-Reject",
      nps_version: "6.3.9600",
      src_ip: "203.0.113.120",
      timestamp: "2024-06-04T10:00:00Z",
    }));
    ok((r.parserUsed ?? "").toLowerCase().includes("nps"),
       `parserUsed contains nps (got ${r.parserUsed})`);
    ok(r.level === "warn", `Access-Reject → warn`);
    ok(r.sourceIp === "203.0.113.120", `src_ip → sourceIp`);
  }

  // ── Microsoft Graph: /identityProtection/riskDetections ────────────────────
  // The canonical risky-user detection event. Real producers include
  // Azure Event Hub exports of Identity Protection, Sentinel risk-event
  // workflows, and the raw Graph API output.
  // Most SIEMs miss this entirely or score `atRisk` as info — this audit
  // forces the level to track the riskState/riskLevel combination
  // operators actually care about.
  section("Microsoft Graph riskDetections (canonical risky-user event)");
  {
    const r = parseLogLine(JSON.stringify({
      id: "rd-001",
      riskType: "anonymizedIPAddress",
      riskEventType: "anonymizedIPAddress",
      riskState: "atRisk",
      riskLevel: "high",
      riskDetail: "none",
      source: "IdentityProtection",
      detectionTimingType: "realtime",
      activity: "signin",
      activityDateTime: "2024-06-04T10:00:00Z",
      detectedDateTime: "2024-06-04T10:00:05Z",
      userId: "guid-1",
      userDisplayName: "Alice W",
      userPrincipalName: "alice@corp.com",
      ipAddress: "185.220.101.42",
      location: { city: "Berlin", state: "BE", countryOrRegion: "DE" },
      additionalInfo: "[{\"key\":\"alertUrl\",\"value\":\"https://...\"}]",
    }));
    ok((r.parserUsed ?? "").toLowerCase().includes("risk") || (r.parserUsed ?? "").includes("identity-protection"),
       `parserUsed indicates risky-user (got ${r.parserUsed})`);
    ok(r.user === "alice@corp.com", `userPrincipalName → user`);
    ok(r.sourceIp === "185.220.101.42", `ipAddress → sourceIp`);
    ok(r.level === "error", `high riskLevel + atRisk → error (got ${r.level})`);
    ok((r.message ?? "").includes("anonymizedIPAddress") || r.action === "anonymizedIPAddress",
       `riskEventType surfaced`);
    ok((r.message ?? "").includes("Berlin") || (r.message ?? "").includes("DE"),
       `location surfaced in message`);
  }

  // ── Microsoft Graph: /identityProtection/riskyUsers ────────────────────────
  // Collection item — different shape: NO riskEventType, just a per-user
  // risk summary. Most parsers reject it because they require riskEventType.
  section("Microsoft Graph riskyUsers (confirmedCompromised)");
  {
    const r = parseLogLine(JSON.stringify({
      id: "user-guid-1",
      userPrincipalName: "alice@corp.com",
      userDisplayName: "Alice W",
      riskLevel: "high",
      riskState: "confirmedCompromised",
      riskDetail: "adminConfirmedUserCompromised",
      riskLastUpdatedDateTime: "2024-06-04T10:30:00Z",
      isProcessing: false,
      isDeleted: false,
    }));
    ok((r.parserUsed ?? "").toLowerCase().includes("risk") || (r.parserUsed ?? "").includes("identity-protection"),
       `parserUsed indicates risky-user (got ${r.parserUsed})`);
    ok(r.user === "alice@corp.com", `userPrincipalName → user`);
    ok(r.level === "error", `confirmedCompromised → error (got ${r.level})`);
    ok((r.message ?? "").includes("confirmedCompromised") || r.action === "confirmedCompromised",
       `riskState surfaced`);
  }

  // ── Microsoft Graph: /auditLogs/signIns with risk fields ───────────────────
  // The canonical Azure AD/Entra sign-in event with Identity Protection
  // risk metadata attached. Existing parseAzureADSignIn matches but
  // ignores the risk fields, so a high-risk sign-in is indistinguishable
  // from a normal success in the gate's eyes — the level stays `info`.
  section("Azure AD sign-in WITH risk fields (Identity Protection enabled)");
  {
    const r = parseLogLine(JSON.stringify({
      id: "sign-in-1",
      createdDateTime: "2024-06-04T10:00:00Z",
      userPrincipalName: "alice@corp.com",
      userDisplayName: "Alice W",
      appDisplayName: "Office 365",
      clientAppUsed: "Browser",
      ipAddress: "203.0.113.99",
      status: { errorCode: 0 },
      riskState: "atRisk",
      riskLevelAggregated: "high",
      riskLevelDuringSignIn: "high",
      riskDetail: "none",
      riskEventTypes: ["anonymizedIPAddress"],
      conditionalAccessStatus: "success",
      location: { city: "Berlin", state: "BE", countryOrRegion: "DE" },
    }));
    ok(r.user === "alice@corp.com", `userPrincipalName → user`);
    ok(r.sourceIp === "203.0.113.99", `ipAddress → sourceIp`);
    ok(r.level === "warn" || r.level === "error",
       `high risk on sign-in must NOT be info (got ${r.level}) — most SIEMs get this wrong`);
  }

  // ── Edge cases real Microsoft Graph emits that operators hit in
  //     production. Each one is a separate failure mode in the wild,
  //     usually because the parser was tuned to one Graph endpoint and
  //     the operator's data feed comes from another. ──────────────────────────
  section("riskDetections — leaked credentials (no `ipAddress`)");
  {
    // Leaked-credentials detections come from credential-monitoring
    // services that never observed the sign-in itself, so they have
    // NO ipAddress / location. Parsers requiring ipAddress drop them.
    const r = parseLogLine(JSON.stringify({
      id: "rd-002",
      riskEventType: "leakedCredentials",
      riskState: "atRisk",
      riskLevel: "high",
      riskDetail: "none",
      source: "IdentityProtection",
      detectedDateTime: "2024-06-04T10:00:00Z",
      userId: "user-guid-2",
      userPrincipalName: "bob@corp.com",
      userDisplayName: "Bob",
      activity: "user",
      additionalInfo: "Credential found on a public dump site.",
    }));
    ok((r.parserUsed ?? "").includes("identity-protection"),
       `parserUsed=identity-protection (got ${r.parserUsed})`);
    ok(r.level === "error", `leakedCredentials + high + atRisk → error (got ${r.level})`);
    ok(r.fields?.findingType === "leakedCredentials",
       `riskEventType → fields.findingType (got ${r.fields?.findingType})`);
    ok(/riskEventType=leakedCredentials/.test(r.message ?? ""),
       `…and the message carries Microsoft's own spelling for the shipped rules`);
    ok(r.action === undefined,
       `action stays a VERDICT column — Identity Protection detects, it never allows/denies (got ${r.action})`);
    ok(r.user === "bob@corp.com", `userPrincipalName → user`);
  }

  section("riskDetections — service-principal sign-in (workload identity)");
  {
    // Microsoft Workload Identity Risk: same shape but the principal is
    // an Azure service principal, not a human user. Operators want
    // these surfaced because compromised SPNs are the top cloud-to-
    // cloud lateral-movement vector.
    const r = parseLogLine(JSON.stringify({
      id: "rd-spn-1",
      riskEventType: "investigationsThreatIntelligence",
      riskState: "atRisk",
      riskLevel: "high",
      riskDetail: "investigationsThreatIntelligence",
      source: "IdentityProtection",
      detectionTimingType: "offline",
      activity: "servicePrincipal",
      activityDateTime: "2024-06-04T10:00:00Z",
      servicePrincipalId: "spn-guid-1",
      servicePrincipalDisplayName: "Some-API-App",
      ipAddress: "185.220.101.55",
      keyIds: ["key-guid-1"],
      location: { city: "Berlin", countryOrRegion: "DE" },
    }));
    ok((r.parserUsed ?? "").includes("identity-protection"),
       `parserUsed=identity-protection (got ${r.parserUsed})`);
    ok(r.level === "error", `high risk SPN sign-in → error`);
    ok(r.sourceIp === "185.220.101.55", `ipAddress → sourceIp`);
    ok((r.message ?? "").includes("Some-API-App") || (r.message ?? "").includes("spn-guid-1"),
       `service-principal identifier surfaced`);
  }

  section("riskyUsers — dismissed (false-positive triage signal)");
  {
    // A dismissed risky-user event MUST score info. Operators need this
    // so the SOC's review doesn't keep generating noise on already-
    // triaged events.
    const r = parseLogLine(JSON.stringify({
      id: "user-guid-3",
      userPrincipalName: "charlie@corp.com",
      userDisplayName: "Charlie",
      riskLevel: "high",
      riskState: "dismissed",
      riskDetail: "adminDismissedAllRiskForUser",
      riskLastUpdatedDateTime: "2024-06-04T10:30:00Z",
    }));
    ok((r.parserUsed ?? "").includes("identity-protection"),
       `parserUsed=identity-protection (got ${r.parserUsed})`);
    ok(r.level === "info",
       `dismissed must be info (got ${r.level})`);
  }

  section("riskyUsers — confirmedSafe");
  {
    const r = parseLogLine(JSON.stringify({
      id: "user-guid-4",
      userPrincipalName: "dave@corp.com",
      riskLevel: "none",
      riskState: "confirmedSafe",
      riskDetail: "aiConfirmedSigninSafe",
      riskLastUpdatedDateTime: "2024-06-04T10:30:00Z",
    }));
    ok((r.parserUsed ?? "").includes("identity-protection"),
       `parserUsed=identity-protection (got ${r.parserUsed})`);
    ok(r.level === "info", `confirmedSafe → info`);
  }

  section("riskyUsers — remediated (post-password-reset)");
  {
    const r = parseLogLine(JSON.stringify({
      id: "user-guid-5",
      userPrincipalName: "eve@corp.com",
      riskLevel: "high",
      riskState: "remediated",
      riskDetail: "userPerformedSecuredPasswordChange",
      riskLastUpdatedDateTime: "2024-06-04T10:30:00Z",
    }));
    ok((r.parserUsed ?? "").includes("identity-protection"),
       `parserUsed=identity-protection (got ${r.parserUsed})`);
    ok(r.level === "info",
       `remediated (user fixed it) → info (got ${r.level})`);
  }

  section("Microsoft Graph @odata array-wrapped riskyUser");
  {
    // Real Graph API output wraps collection results in
    //   { "@odata.context": "...", "value": [ ... ] }
    // Some SIEMs forward the outer wrapper to ingest. Verify the
    // array-of-items shape (which parseJSON unwraps to the first
    // element) is handled.
    const r = parseLogLine(JSON.stringify([{
      id: "user-guid-6",
      userPrincipalName: "fiona@corp.com",
      userDisplayName: "Fiona",
      riskLevel: "high",
      riskState: "atRisk",
      riskDetail: "none",
    }]));
    ok((r.parserUsed ?? "").includes("identity-protection"),
       `parserUsed=identity-protection (got ${r.parserUsed})`);
    ok(r.user === "fiona@corp.com", `array-wrapped Graph item → user`);
  }

  section("Risky sign-in — atypicalTravel (impossible-travel)");
  {
    // atypicalTravel is the most actionable risky-sign-in detection.
    // Real producers ship current location plus historical context in
    // additionalInfo. Make sure the parser scores error AND the travel
    // context isn't lost.
    const r = parseLogLine(JSON.stringify({
      id: "rd-travel-1",
      riskEventType: "atypicalTravel",
      riskType: "atypicalTravel",
      riskState: "atRisk",
      riskLevel: "high",
      riskDetail: "none",
      source: "IdentityProtection",
      activity: "signin",
      activityDateTime: "2024-06-04T10:00:00Z",
      userPrincipalName: "grace@corp.com",
      ipAddress: "185.220.101.99",
      location: { city: "Moscow", countryOrRegion: "RU" },
      additionalInfo: "[{\"Key\":\"PreviousIPAddress\",\"Value\":\"203.0.113.5\"},{\"Key\":\"PreviousLocation\",\"Value\":\"San Francisco, US\"}]",
    }));
    ok((r.parserUsed ?? "").includes("identity-protection"),
       `parserUsed=identity-protection (got ${r.parserUsed})`);
    ok(r.level === "error", `atypicalTravel + high → error`);
    ok(r.fields?.findingType === "atypicalTravel",
       `atypicalTravel surfaced in fields.findingType (got ${r.fields?.findingType})`);
    ok(/riskEventType=atypicalTravel/.test(r.message ?? ""),
       `…and in the message, so the Azure AD Risky Sign-In rules match`);
    ok(r.action === undefined,
       `action is not polluted with a risk type (got ${r.action})`);
    ok((r.message ?? "").includes("Moscow") || (r.message ?? "").includes("RU"),
       `current location in message`);
  }

  section("Azure AD sign-in — high risk DURING sign-in AND errorCode != 0");
  {
    // Combined signal: high risk DURING the sign-in AND it failed.
    // Some parsers surface only "failed" and miss the risk context,
    // scoring it as a normal failed login.
    const r = parseLogLine(JSON.stringify({
      createdDateTime: "2024-06-04T10:00:00Z",
      userPrincipalName: "henry@corp.com",
      appDisplayName: "Office 365",
      clientAppUsed: "Browser",
      ipAddress: "185.220.101.77",
      status: { errorCode: 50158, failureReason: "External challenge not satisfied." },
      riskState: "atRisk",
      riskLevelDuringSignIn: "high",
      riskEventTypes: ["malware"],
    }));
    ok(r.user === "henry@corp.com", `userPrincipalName → user`);
    ok(r.level === "error",
       `failed sign-in WITH high risk → error (got ${r.level})`);
    ok(r.action === "malware" || (r.message ?? "").includes("malware"),
       `riskEventType surfaced`);
  }

  // ── M365 Defender XDR incident ────────────────────────────────────────────
  section("M365 Defender XDR incident with related entities");
  {
    const r = parseLogLine(JSON.stringify({
      incidentId: 7042,
      displayName: "Multi-stage incident on multiple endpoints",
      severity: "High",
      status: "Active",
      classification: null,
      determination: null,
      createdTime: "2024-06-04T10:00:00Z",
      assignedTo: "soc-lead@corp.com",
      entities: [
        { entityType: "User", accountName: "alice", upn: "alice@corp.com" },
        { entityType: "Ip", ipAddress: "185.220.101.42" },
        { entityType: "File", sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
      ],
    }));
    ok((r.parserUsed ?? "").includes("m365-defender") || (r.parserUsed ?? "").includes("defender"),
       `parserUsed indicates m365-defender (got ${r.parserUsed})`);
    ok(r.level === "error", `High severity → error`);
    ok(r.user === "alice" || r.user === "alice@corp.com",
       `User entity → user (got ${r.user})`);
    ok(r.sourceIp === "185.220.101.42", `Ip entity → sourceIp`);
  }

  // ── Summary ────────────────────────────────────────────────────────────────
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failures.length > 0) {
    console.log("\nFailures (each is a real field-capture or detection gap):");
    failures.forEach(f => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All Microsoft parsers capture the security-critical fields");
}

main().catch(err => { console.error("crash:", err); process.exit(2); });
