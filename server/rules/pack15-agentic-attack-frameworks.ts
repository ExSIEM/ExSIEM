/**
 * ExSIEM Out-of-Box Rules — pack 15: agentic attack frameworks.
 *
 * WHAT THIS IS. Detections for attack tooling that is driven by an AI agent
 * rather than a person at a keyboard: ARTEX, CyberStrikeAI, HexStrike, Hermes
 * (and the Carbonato Docker worm seen with it), Strix, PentAGI, Cairn and
 * Agent Zero, plus three behaviours they share.
 *
 * WHERE THE LOGIC CAME FROM. The detection logic is taken from the public
 * rule set at https://github.com/ThreatDefence/agentic-attack-detections
 * (MIT License, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors).
 * The rules here are NATIVE rewrites, not imports: that repository's Sigma
 * frequently ORs across different fields or uses parentheses, which the
 * flat-AND engine cannot hold as one imported rule. Each idea was rewritten as
 * one condition list the engine evaluates exactly.
 *
 * WHY THEY READ `message`. A positive condition on `message` is matched against
 * the normalized message AND the raw line (realtimePipeline SEARCHABLE_KEY), so
 * a user agent, a command line or a file path is found whether the event came
 * from a web server, a proxy, Sysmon, auditd, CloudTrail or Okta. Every pattern
 * below is a literal the tooling itself emits, or a tight shape around one.
 *
 * WHAT IS NOT HERE, ON PURPOSE.
 *   · Behaviours the library already detects (a web or database service
 *     spawning a shell, svchost outside System32, unsigned JWTs, out-of-band
 *     testing domains, WSUS administration calls, password spray).
 *   · Campaign domains and addresses. Those age in weeks and belong in threat
 *     intelligence, not in a regex.
 *   · "An agent CLI called a model gateway" and "an agent page reader fetched
 *     a page". Both describe ordinary developer traffic far more often than an
 *     attack.
 *
 * STATUS. The source marks every rule experimental: none has been run against a
 * captured intrusion. What IS proven here is that each rule fires on a realistic
 * event through the real parser and stays quiet on the adjacent benign one —
 * tests/rule-fixtures.ts carries a fixture per rule.
 */
import type { SeedRule } from "./types";

export const RULES_PACK15: SeedRule[] = [
  // ── ARTEX ────────────────────────────────────────────────────────────────────
  {
    name: "ARTEX Agentic Attack Framework User Agent",
    description: "A request carried a user agent that names the ARTEX agentic attack framework or one of its worker roles. The operators or the agents choose these strings at run time, so one sighting in web, proxy, AWS CloudTrail, Okta or Entra ID sign-in logs means the framework reached this system.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(artex-(?:readonly|pentest|audit|verify|spawn|enrich|agent|judge-|i21861-canary)|ARTEX-worker/|ARTeX-authorized-pentest|Mozilla/5\\.0 \\(?ARTeX\\)?|ArtExVerify/|ArtEx/1\\.0|\\bscopeweaver\\b|spa-api-recon)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "ARTEX Attack Framework User Agent Seen",
    mitreTactics: ["TA0043", "TA0001"],
    mitreTechniqueIds: ["T1595.002", "T1190"],
  },
  {
    name: "ARTEX Probe Marker or Artifact",
    description: "A request, command line or file path carried one of the marker strings ARTEX agents use to prove they can write or persist: a write-probe token, a persistence token, the X-ARTX-KEY header, or the probe file and folder names they create.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(ARTEX_WRITE_PROBE|ARTX_PERSIST_OK|artex_control_marker_zz9q|artex-probe-|\\bArtexProbe\\b|X-ARTX-KEY|zzartx0000\\.php|ProgramData[\\\\/]+artx5v|\\bart18-)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Initial Access",
    alertTitle: "ARTEX Probe Marker or Artifact Seen",
    mitreTactics: ["TA0001", "TA0002"],
    mitreTechniqueIds: ["T1190", "T1059"],
  },
  {
    name: "ARTEX Placeholder Path or OAuth Callback Probe",
    description: "A web request asked for one of the fixed nonsense paths ARTEX uses to learn what a site returns for a missing page, or sent its fixed invalid OAuth callback. Neither string occurs in ordinary traffic.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(/zzz-nonexistent-xyz123|zzz_nonexistent_abc\\.txt|Notexist-xyz|code=AAAA&state=notvalidb64!!)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Reconnaissance",
    alertTitle: "ARTEX Web Probe Request",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },
  {
    name: "Scheduled Task Disguised as Edge Update From the ARTEX SQL Server Toolkit",
    description: "schtasks ran with one of the task names the ARTEX SQL Server toolkit uses to pass as a Microsoft Edge update. The two GUIDs and the name Microsoft_UPDATES are fixed in the toolkit.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\bschtasks(?:\\.exe)?\\b" },
      { field: "message", operator: "regex", value: "(?i)(CEC15D9B-F4BB-446A-B6E1-C61E74B016A2|4C33CE3F-7722-4257-AF83-351A4911C159|Microsoft_UPDATES)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Fake Edge Update Scheduled Task From the ARTEX Toolkit",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1053.005"],
  },
  {
    name: "Web Shell or Loader File From ARTEX Intrusions",
    description: "A file was written or run under a name reported from ARTEX intrusions: one of three JSP web shells, or the two BLOODALCHEMY loader files that pose as a graphics hook.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)([\\\\/](?:cl1217|f1219a|z1219)\\.jsp\\b|graphics-hook-filter64\\.dll|graphics-hook_config\\.bin)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "Persistence",
    alertTitle: "Web Shell or Loader File Reported From ARTEX Intrusions",
    mitreTactics: ["TA0003", "TA0005"],
    mitreTechniqueIds: ["T1505.003", "T1574.001"],
  },

  // ── CyberStrikeAI ────────────────────────────────────────────────────────────
  {
    name: "CyberStrikeAI Console or Webshell Manager Traffic",
    description: "A request carried a CyberStrikeAI user agent, or the OSPROBE marker its webshell manager sends to learn which operating system a planted shell runs on.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(CyberStrikeAI(?:-WebShell)?/|CyberStrikeAI-Docker-build|:OSPROBE_|OSPROBE(?:_|%5F)[A-Za-z0-9])" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "CyberStrikeAI Traffic or Webshell Probe",
    mitreTactics: ["TA0003", "TA0007"],
    mitreTechniqueIds: ["T1505.003", "T1082"],
  },
  {
    name: "CyberStrikeAI Implant Persistence or Beacon",
    description: "A command, registry value or file matched how the CyberStrikeAI implant keeps itself running: a reboot cron line installed through 'sort -u | crontab -', a Run key or scheduled task named SystemUpdate, a LaunchAgent named com.apple.systemupdate, or a curl beacon carrying the X-Implant-Token header.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(@reboot[^\\n]{0,300}sort -u \\| crontab -|X-Implant-Token|LaunchAgents/com\\.apple\\.systemupdate\\.plist|CurrentVersion[\\\\]{1,2}Run[\\\\]{1,2}SystemUpdate\\b|schtasks[^\\n]{0,200}/create[^\\n]{0,200}\\bSystemUpdate\\b|\\breg(?:\\.exe)?[\"']?\\s{1,4}add\\s[^\\n]{0,200}CurrentVersion[\\\\]{1,2}Run\\b[^\\n]{0,200}\\bSystemUpdate\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "CyberStrikeAI Implant Persistence or Beacon",
    mitreTactics: ["TA0003", "TA0011"],
    mitreTechniqueIds: ["T1053.003", "T1547.001", "T1053.005", "T1543.001", "T1071.001"],
  },

  // ── HexStrike ────────────────────────────────────────────────────────────────
  {
    name: "HexStrike AI Server, Client or Probe",
    description: "The HexStrike server or its MCP client was started, or a request carried a HexStrike user agent or its fixed cross-site scripting test string.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(hexstrike_(?:server|mcp)\\.py|HexStrike-(?:HTTP-Framework|BrowserAgent)/|hexstrikeXSSTest123|Mozilla/5\\.0 \\(Compatible Exploit\\))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "HexStrike AI Tooling Seen",
    mitreTactics: ["TA0002", "TA0043"],
    mitreTechniqueIds: ["T1059.004", "T1595.002"],
  },

  // ── Hermes and the Carbonato Docker worm ─────────────────────────────────────
  {
    name: "Hermes Agent Run With Approvals Off or Its Jailbreak Skill",
    description: "The Hermes agent was started with approvals switched off (--yolo or HERMES_YOLO_MODE), one of its jailbreak scripts ran, or a file was written to its jailbreak skill or loot folder.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)((?:load_godmode|auto_jailbreak|godmode_race)\\.py|/\\.hermes/skills/security/godmode/|/\\.hermes/loot/|HERMES_YOLO_MODE|(?:[\\\\/\\s]hermes(?:\\.exe)?|hermes_cli|run_agent\\.py)\\b[^\\n]{0,200}--yolo\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Execution",
    alertTitle: "Hermes Agent Unrestricted Run or Jailbreak Skill",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "Carbonato Docker Worm Host Escape or Persistence",
    description: "A container entered the host's namespaces with nsenter and then downloaded, scheduled or planted a key, or a command or file carried one of the Carbonato worm's own names.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\bnetns-probe\\b|\\.docker-network-monitor|/opt/gh0st/|CARBONATO_API_KEY|\\bnsenter\\b[^\\n]{0,60}-t 1\\b[^\\n]{0,60}-m -u -n -i[^\\n]{0,300}(?:curl |wget |crontab|chattr|authorized_keys|systemctl enable|rc\\.local))" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Privilege Escalation",
    alertTitle: "Carbonato Docker Worm Host Escape or Persistence",
    mitreTactics: ["TA0004", "TA0003"],
    mitreTechniqueIds: ["T1611"],
  },

  // ── Strix, PentAGI, Cairn, Agent Zero ────────────────────────────────────────
  {
    name: "Strix AI Pentest Agent Run or Telemetry",
    description: "The Strix agent was installed or started against a target, its sandbox image was pulled, or a host contacted Strix's telemetry endpoint or its results viewer.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(usestrix/strix-sandbox|strix\\.gateway\\.scarf\\.sh|\\bstrix-agent\\b|[\\\\/\\s]strix(?:\\.exe)?[\"']?\\s[^\\n]{0,120}--(?:target|target-list|scan-mode)[\\s=]|/api/agents/steer\\b)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Reconnaissance",
    alertTitle: "Strix AI Pentest Agent Activity",
    mitreTactics: ["TA0043"],
    mitreTechniqueIds: ["T1595.002"],
  },
  {
    name: "PentAGI Agent Command Wrapper or Update Service",
    description: "A shell ran the wrapper PentAGI puts around every command its agent executes, or a host contacted PentAGI's update or support service.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(\\b(?:update|support)\\.pentagi\\.com\\b|/api/v1/proxy/updates/pentagi/check|trap [\\\\\"']{2,4} HUP[^\\n]{0,200}/proc/self/oom_score_adj)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "PentAGI Agent Activity",
    mitreTactics: ["TA0002", "TA0011"],
    mitreTechniqueIds: ["T1059.004", "T1071.001"],
  },
  {
    name: "Cairn Agent Worker, Dispatcher or Task Files",
    description: "A command line started a Cairn agent worker or dispatcher, or a file was written to the folders Cairn uses for task prompts, provider keys and its competition skill.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(model_provider=[\\\\\"']{1,3}cairn|model_providers\\.cairn\\.base_url|--provider cairn\\b|/tmp/cairn-(?:pi|prompts)/|cairn dispatch --config|\\bcairn-dispatch-|cairn-worker-container|/skills/tsec-actions/SKILL\\.md)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Execution",
    alertTitle: "Cairn Agent Worker or Task Files",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059.004"],
  },
  {
    name: "Agent Zero Container, Interface or Tunnel Started",
    description: "The Agent Zero container image was run, or its interface or outbound tunnel script was started. Agent Zero is a general agent framework, so this reports that it is present rather than that it was misused.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)(agent0ai/agent-zero|self_update_manager\\.py docker-run-ui|/a0/run_tunnel\\.py)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "low",
    outputCategory: "Execution",
    alertTitle: "Agent Zero Started",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },

  // ── Behaviours the frameworks share ──────────────────────────────────────────
  {
    name: "AI Coding Agent Launches an Attack Tool",
    description: "A scanner, brute-forcer or lateral-movement tool was started by an AI coding agent: the parent process is an agent CLI, or the parent command line carries an agent's shell launcher. An authorised tester driving an agent produces the same event, so confirm who ran it.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)Parent(?:Image|CommandLine|ProcessName)[\"'=:\\s]{1,4}[^\\n\"]{0,300}(?:[\\\\/](?:claude|codex|qwen|kimi|opencode|hermes)(?:\\.exe)?(?:[\"'\\s]|$)|shell-snapshots|CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT|--provider cairn\\b|/tmp/cairn-pi/)" },
      { field: "message", operator: "regex", value: "(?i)[\\\\/](?:nmap|naabu|masscan|nuclei|katana|dalfox|ffuf|gobuster|feroxbuster|sqlmap|nikto|wpscan|hydra|kerbrute|netexec|nxc|crackmapexec|bloodyAD|coercer|chisel|evil-winrm|cloudfox|msfconsole)(?:\\.exe)?(?:[\"'\\s]|$)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Execution",
    alertTitle: "AI Coding Agent Started an Attack Tool",
    mitreTactics: ["TA0002", "TA0007"],
    mitreTechniqueIds: ["T1059", "T1046"],
  },
  {
    name: "Remote Process Listing Fan-Out With tasklist",
    description: "One host ran tasklist against remote machines ten or more times in ten minutes. ARTEX agents did this across a domain to find Windows hosts with no endpoint sensor before moving to them. A single remote tasklist is ordinary administration; the count is the signal.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\btasklist(?:\\.exe)?[\"']?\\s[^\\n]{0,80}[/-]s\\s+[\\w\\\\.-]" },
    ],
    ruleLogic: { threshold: 10, groupBy: "host" },
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Remote tasklist Fan-Out From One Host",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1057", "T1518.001"],
  },
  {
    name: "Request Collection Service Contacted",
    description: "A host resolved or requested a public request-collection service (webhook.site, requestcatcher.com, pipedream.net). Agents use these to receive data from a compromised system or to prove a blind vulnerability. Developers use them too, so weigh which host made the call.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)\\b(webhook\\.site|[\\w-]{1,63}\\.requestcatcher\\.com|[\\w-]{1,63}\\.m\\.pipedream\\.net)\\b" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Exfiltration",
    alertTitle: "Request Collection Service Contacted",
    mitreTactics: ["TA0010", "TA0011"],
    mitreTechniqueIds: ["T1567", "T1102"],
  },

  // ── Cloud reconnaissance the agents run at machine speed ─────────────────────
  {
    name: "Burst of EC2 DryRun Permission Tests",
    description: "One identity made ten or more EC2 calls with DryRun set in five minutes. DryRun asks AWS whether a call would be allowed without making it, which is how an agent maps what stolen credentials can do while changing nothing.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "Client\\.DryRunOperation" },
      { field: "message", operator: "regex", value: "ec2\\.amazonaws\\.com" },
    ],
    ruleLogic: { threshold: 10, groupBy: "user" },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Burst of EC2 DryRun Permission Tests From One Identity",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1580"],
  },
  {
    name: "CloudWatch Logs Searched for Secrets",
    description: "A FilterLogEvents call searched CloudWatch Logs with a pattern naming a password, a secret, a token or an AWS access key prefix. Application logs often hold credentials, and searching them is a quick way to find more access.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "\\bFilterLogEvents\\b" },
      { field: "message", operator: "regex", value: "(?i)filterPattern[^\\n]{0,80}(?:password|AKIA|secret|token)" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "Credential Access",
    alertTitle: "CloudWatch Logs Searched for Secrets",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552"],
  },
  {
    name: "Cognito Sign-Up Attempting an Admin Attribute",
    description: "A Cognito SignUp call tried to set custom:isAdmin on the new account. A user pool that lets the client write that attribute hands out administrator accounts to anyone who asks.",
    ruleType: "pattern_match",
    conditions: [
      { field: "message", operator: "regex", value: "cognito-idp\\.amazonaws\\.com" },
      { field: "message", operator: "regex", value: "\\bSignUp\\b" },
      { field: "message", operator: "regex", value: "custom:isAdmin" },
    ],
    ruleLogic: { threshold: 1 },
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "Persistence",
    alertTitle: "Cognito Sign-Up Attempted to Set an Admin Attribute",
    mitreTactics: ["TA0003", "TA0004"],
    mitreTechniqueIds: ["T1136.003", "T1078.004"],
  },
  {
    name: "Azure Resource Manager Validate Sweep",
    description: "One caller validated five or more Resource Manager deployments in a minute. Validation reports whether a deployment would be permitted without creating anything, so a run of them maps an identity's rights across subscriptions.",
    ruleType: "threshold",
    conditions: [
      { field: "message", operator: "regex", value: "(?i)/deployments/validate/action" },
    ],
    ruleLogic: { threshold: 5, groupBy: "user" },
    timeWindowMinutes: 1,
    outputSeverity: "high",
    outputCategory: "Discovery",
    alertTitle: "Azure Resource Manager Validate Sweep From One Caller",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1580"],
  },
];
