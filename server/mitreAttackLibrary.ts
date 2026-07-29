/**
 * ExSIEM MITRE ATT&CK Threat Detection Library v0.1.0
 *
 * Covers all 14 MITRE ATT&CK tactics with:
 *   - AI prompt templates for each tactic
 *   - Specific techniques and sub-techniques to detect
 *   - Log pattern signatures (regex) for rule-based fallback
 *   - Severity mapping per technique
 *   - IOC extraction hints for each category
 *
 * Used by:
 *   - realtimePipeline.ts (AI analysis of sampled logs)
 *   - aiService.ts (file upload analysis)
 *   - Out-of-box correlation rules (seeded on first install)
 *
 * #StumpIndustriesLLC;)
 */

// ── MITRE ATT&CK Tactic Definitions ─────────────────────────────────────────

export interface MitreTactic {
  id: string;            // e.g., "TA0001"
  name: string;
  description: string;
  techniques: MitreTechnique[];
  aiPrompt: string;      // System prompt for AI analysis targeting this tactic
}

export interface MitreTechnique {
  id: string;            // e.g., "T1566.001"
  name: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low";
  logPatterns: RegExp[];  // Fast rule-based detection patterns
  iocTypes: string[];     // What IOCs to extract: "ip", "domain", "hash", "url", "email"
  dataSources: string[];  // Where to look: "auth", "network", "process", "file", "dns"
}

// ── Tactic 1: Reconnaissance (TA0043) ────────────────────────────────────────

const reconnaissance: MitreTactic = {
  id: "TA0043",
  name: "Reconnaissance",
  description: "Adversary gathering information to plan future operations",
  techniques: [
    {
      id: "T1595.001", name: "Active Scanning: Scanning IP Blocks",
      description: "Port scanning, service enumeration, vulnerability scanning",
      severity: "medium",
      logPatterns: [
        /\b(nmap|masscan|zmap|shodan|censys)\b/i,
        /port\s*scan/i,
        /SYN\s+scan/i,
        /\b(connection|connect)\s+(refused|reset|timeout)\b.*(\d+\s+(times|attempts))/i,
        /multiple\s+connection\s+attempts\s+from/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["network", "firewall"],
    },
    {
      id: "T1589", name: "Gather Victim Identity Information",
      description: "Harvesting emails, credentials, employee names from public sources",
      severity: "low",
      logPatterns: [
        /\b(harvesting|enumerat|scraping)\s+(email|user|employee)/i,
        /LDAP\s+(enum|query|search).*wildcard/i,
        /user\s+enum/i,
      ],
      iocTypes: ["email", "domain"],
      dataSources: ["auth", "dns", "web"],
    },
    {
      id: "T1590", name: "Gather Victim Network Information",
      description: "DNS enumeration, network topology discovery, WHOIS lookups",
      severity: "low",
      logPatterns: [
        /\b(zone\s+transfer|AXFR|IXFR)\b/i,
        /dns\s+(enum|brute|recon)/i,
        /\b(dig|dnsenum|fierce|dnsrecon)\b/i,
      ],
      iocTypes: ["domain", "ip"],
      dataSources: ["dns", "network"],
    },
  ],
  aiPrompt: `You are analyzing security logs for RECONNAISSANCE activity (MITRE ATT&CK TA0043).
Look for: port scanning, service enumeration, DNS zone transfers, LDAP queries, vulnerability scanning (nmap, masscan, Shodan), OSINT gathering, email harvesting.
Key indicators: rapid connection attempts to many ports, sequential IP scanning, DNS AXFR requests, unusual LDAP wildcard queries, repeated 403/404 responses indicating directory brute-forcing.`,
};

// ── Tactic 2: Resource Development (TA0042) ──────────────────────────────────

const resourceDevelopment: MitreTactic = {
  id: "TA0042",
  name: "Resource Development",
  description: "Adversary establishing resources to support operations",
  techniques: [
    {
      id: "T1583.001", name: "Acquire Infrastructure: Domains",
      description: "Newly registered domains, typosquatting, lookalike domains",
      severity: "medium",
      logPatterns: [
        /\b(typosquat|lookalike|homoglyph|punycode)\b/i,
        /newly.registered.domain/i,
        /domain\s+age\s*[:<]\s*\d+\s*day/i,
      ],
      iocTypes: ["domain"],
      dataSources: ["dns", "web"],
    },
    {
      id: "T1588.001", name: "Obtain Capabilities: Malware",
      description: "Known malware tools, exploit kits, RATs being downloaded or detected",
      severity: "critical",
      logPatterns: [
        /\b(cobalt\s*strike|metasploit|mimikatz|empire|covenant|sliver)\b/i,
        /\b(exploit\s*kit|angler|nuclear|rig|magnitude)\b/i,
        /\b(rat|remote\s*access\s*trojan|njrat|darkcomet|gh0st)\b/i,
      ],
      iocTypes: ["hash", "ip", "domain"],
      dataSources: ["file", "network", "process"],
    },
  ],
  aiPrompt: `You are analyzing security logs for RESOURCE DEVELOPMENT activity (MITRE ATT&CK TA0042).
Look for: connections to newly registered domains (<30 days old), downloads of known offensive tools (Cobalt Strike, Metasploit, Mimikatz), typosquatting domains, staging infrastructure setup, SSL certificates from free CAs on suspicious domains.`,
};

// ── Tactic 3: Initial Access (TA0001) ────────────────────────────────────────

const initialAccess: MitreTactic = {
  id: "TA0001",
  name: "Initial Access",
  description: "Adversary trying to get into your network",
  techniques: [
    {
      id: "T1566.001", name: "Phishing: Spearphishing Attachment",
      description: "Malicious email attachments (Office macros, PDFs, archives)",
      severity: "high",
      logPatterns: [
        /\b(phish|spearphish|malicious\s+attachment)\b/i,
        /\b(macro|vba|powershell)\s+(enabled|executed|blocked)\b.*\b(doc|xls|ppt)/i,
        /email[^\n]{0,120}\b(quarantine|block|reject)\b[^\n]{0,120}\b(attachment|zip|exe|scr|js|vbs)\b/i,
        /\bsuspicious\s+(attachment|file)\s+received\b/i,
      ],
      iocTypes: ["email", "hash", "domain"],
      dataSources: ["email", "file"],
    },
    {
      id: "T1566.002", name: "Phishing: Spearphishing Link",
      description: "Malicious URLs in emails, credential harvesting pages",
      severity: "high",
      logPatterns: [
        /click[^\n]{0,120}\b(suspicious|malicious|phish)\b[^\n]{0,120}\b(url|link)\b/i,
        /credential\s+(harvest|phish|theft)/i,
        /\bfake\s+(login|signin|authentication)\s+page\b/i,
      ],
      iocTypes: ["url", "domain", "email"],
      dataSources: ["email", "web", "dns"],
    },
    {
      id: "T1190", name: "Exploit Public-Facing Application",
      description: "SQL injection, RCE, path traversal, SSRF against web apps",
      severity: "critical",
      logPatterns: [
        /\b(sql\s*injection|sqli|union\s+select|or\s+1\s*=\s*1)\b/i,
        /\b(xss|cross[.-]site\s*script|<script>)\b/i,
        /\b(path\s*traversal|directory\s*traversal|\.\.\/|\.\.\\)/i,
        /\b(remote\s*code\s*execution|rce|command\s*injection)\b/i,
        /\b(ssrf|server.side.request.forgery)\b/i,
        /\b(CVE-\d{4}-\d+)\b/i,
        /\b(log4shell|log4j|spring4shell|shellshock|heartbleed)\b/i,
      ],
      iocTypes: ["ip", "url"],
      dataSources: ["web", "network"],
    },
    {
      id: "T1133", name: "External Remote Services",
      description: "Unauthorized VPN, RDP, SSH access from external IPs",
      severity: "high",
      logPatterns: [
        /\b(vpn|rdp|ssh|citrix|teamviewer|anydesk)\b.*\b(external|unknown|foreign)\b/i,
        /remote\s+(desktop|access).*\b(unauthorized|suspicious|blocked)\b/i,
        /\bRDP\b.*\b(brute|failed|invalid)\b/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["auth", "network"],
    },
    {
      id: "T1078", name: "Valid Accounts",
      description: "Use of stolen/compromised credentials, impossible travel, unusual login times",
      severity: "high",
      logPatterns: [
        /\b(compromised|stolen|leaked)\s+(credential|account|password)\b/i,
        /impossible\s+travel/i,
        /login.*\b(unusual|anomal|suspicious)\s+(time|location|country|geo)/i,
        /\b(concurrent|simultaneous)\s+session/i,
      ],
      iocTypes: ["ip", "email"],
      dataSources: ["auth"],
    },
    {
      id: "T1195", name: "Supply Chain Compromise",
      description: "Malware injected via software supply chain, compromised update mechanism, or third-party library",
      severity: "critical",
      logPatterns: [
        /\b(supply.chain|solarwinds|kaseya|codecov|3cx|movitronic|xz.utils|open.source.*backdoor)\b/i,
        /\b(software.update|package.update)\s+.*\b(tamper|backdoor|malicious|compromised)\b/i,
        /\b(dependency.confusion|typosquat)\b/i,
        /\bnpm.*malicious|pypi.*malicious|nuget.*malicious\b/i,
      ],
      iocTypes: ["hash", "domain", "url"],
      dataSources: ["file", "network"],
    },
    {
      id: "T1189", name: "Drive-by Compromise",
      description: "Malicious code executed when user visits a compromised or malicious website",
      severity: "high",
      logPatterns: [
        /\b(drive.by|watering.hole|malvertis|browser.exploit)\b/i,
        /\b(exploit.kit|nuclear.ek|angler.ek|magnitude.ek|rig.ek)\b/i,
        /browser.*\b(exploit|shellcode|heap.spray)\b/i,
        /\b(malicious.redirect|iframe.inject)\b/i,
      ],
      iocTypes: ["url", "ip", "hash"],
      dataSources: ["web", "endpoint"],
    },
  ],
  aiPrompt: `You are analyzing security logs for INITIAL ACCESS attempts (MITRE ATT&CK TA0001).
Look for: phishing indicators (malicious attachments, credential harvesting URLs), exploitation of public-facing apps (SQLi, XSS, RCE, path traversal, CVE exploits), unauthorized remote access (VPN/RDP/SSH from unknown IPs), compromised credentials (impossible travel, unusual login patterns), supply chain compromise indicators.
Pay special attention to: CVE references, web application firewall (WAF) blocks, email gateway quarantine events, failed authentication from multiple geolocations.`,
};

// ── Tactic 4: Execution (TA0002) ─────────────────────────────────────────────

const execution: MitreTactic = {
  id: "TA0002",
  name: "Execution",
  description: "Adversary trying to run malicious code",
  techniques: [
    {
      id: "T1059.001", name: "Command and Scripting: PowerShell",
      description: "Malicious PowerShell execution, encoded commands, download cradles",
      severity: "high",
      logPatterns: [
        /powershell.*(-enc|-encodedcommand|-e\s+[A-Za-z0-9+\/=]{20,})/i,
        /powershell.*(invoke-expression|iex|invoke-webrequest|downloadstring|invoke-mimikatz)/i,
        /powershell.*(-nop|-noprofile|-sta|-windowstyle\s+hidden)/i,
        /\bpowershell\b.*\b(bypass|unrestricted|hidden)\b/i,
      ],
      iocTypes: ["hash", "url", "ip"],
      dataSources: ["process", "file"],
    },
    {
      id: "T1059.003", name: "Command and Scripting: Windows Command Shell",
      description: "Suspicious cmd.exe usage, batch scripts, command chaining",
      severity: "medium",
      logPatterns: [
        /cmd\.exe.*\/c\s+.*(whoami|net\s+user|net\s+localgroup|systeminfo|ipconfig|tasklist)/i,
        /cmd\.exe.*\b(certutil|bitsadmin|mshta|regsvr32|rundll32)\b/i,
        /cmd\.exe.*>.*\.(txt|log|csv)/i,
      ],
      iocTypes: ["hash"],
      dataSources: ["process"],
    },
    {
      id: "T1059.004", name: "Command and Scripting: Unix Shell",
      description: "Suspicious bash/sh execution, reverse shells, cron abuse",
      severity: "high",
      logPatterns: [
        /\bbash\b.*-c\s*['"]\s*(curl|wget|python|perl|ruby|nc|ncat).*\|.*\b(bash|sh)\b/i,
        /\b(reverse|bind)\s*shell\b/i,
        /\/dev\/tcp\//i,                          // bash reverse shell: bash -i >& /dev/tcp/x/port
        /\b(mkfifo|nc\s+-[elp])/i,
        /\bcrontab\b.*(-e|-l)\b/i,
        /\bchmod\b.*\+x\b.*\/(tmp|dev\/shm|var\/tmp)/i,
      ],
      iocTypes: ["ip", "hash"],
      dataSources: ["process", "file"],
    },
    {
      id: "T1053.005", name: "Scheduled Task/Job: Cron",
      description: "Malicious scheduled tasks or cron jobs for persistence/execution",
      severity: "medium",
      logPatterns: [
        /cron.*\b(curl|wget|python|perl|nc|bash\s+-c)\b/i,
        /schtasks.*\/(create|change)\b/i,
        /at\s+\d+:\d+\s+/i,
      ],
      iocTypes: [],
      dataSources: ["process", "file"],
    },
    {
      id: "T1047", name: "Windows Management Instrumentation",
      description: "WMI used for remote execution, persistence, or lateral movement",
      severity: "high",
      logPatterns: [
        /\b(wmic|wmi|WmiPrvSE|winmgmt)\b.*\b(process\s+call\s+create|invoke|exec)\b/i,
        /\bWin32_Process\b.*\bCreate\b/i,
        /\bwmiprvse\.exe\b.*\b(cmd|powershell|cscript|wscript)\b/i,
        /\b(impacket|wmicexec|wmiexec)\b/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["process", "windows"],
    },
  ],
  aiPrompt: `You are analyzing security logs for EXECUTION activity (MITRE ATT&CK TA0002).
Look for: encoded PowerShell commands, download cradles (IEX, Invoke-WebRequest), living-off-the-land binaries (LOLBins: certutil, mshta, regsvr32, rundll32, bitsadmin), reverse shell patterns, scripting engine abuse (wscript, cscript, python, perl), malicious scheduled tasks/cron jobs, WMI execution, Office macro execution.
Key indicators: Base64-encoded command lines, execution from temp directories, parent-child process anomalies (Word spawning PowerShell), hidden window styles.`,
};

// ── Tactic 5: Persistence (TA0003) ───────────────────────────────────────────

const persistence: MitreTactic = {
  id: "TA0003",
  name: "Persistence",
  description: "Adversary trying to maintain their foothold",
  techniques: [
    {
      id: "T1543.003", name: "Create or Modify System Process: Windows Service",
      description: "Malicious services, service DLL hijacking",
      severity: "high",
      logPatterns: [
        /\b(sc\s+(create|config)|new-service|install.*service)\b/i,
        /service\s+(install|creat|modif).*\b(suspicious|unknown|temp|tmp)\b/i,
        /\bsvchost\b.*\b(unusual|unknown|suspicious)\s+dll\b/i,
      ],
      iocTypes: ["hash"],
      dataSources: ["process", "file"],
    },
    {
      id: "T1547.001", name: "Boot or Logon Autostart: Registry Run Keys",
      description: "Registry autostart modifications, startup folder additions",
      severity: "high",
      logPatterns: [
        /registry.*(run|runonce|winlogon|shell|userinit)/i,
        /\b(HKLM|HKCU)\\.*\\(Run|RunOnce)\b/i,
        /startup\s+folder.*\.(exe|dll|bat|vbs|ps1|lnk)/i,
      ],
      iocTypes: ["hash"],
      dataSources: ["file", "process"],
    },
    {
      id: "T1136", name: "Create Account",
      description: "Unauthorized account creation for persistent access",
      severity: "high",
      logPatterns: [
        /\b(useradd|adduser|net\s+user\s+\w+\s+\/add|New-LocalUser)\b/i,
        /account\s+(creat|add).*\b(admin|root|system|backdoor)\b/i,
        /\bnew\s+user\s+account\b/i,
      ],
      iocTypes: [],
      dataSources: ["auth", "process"],
    },
    {
      id: "T1098", name: "Account Manipulation",
      description: "Adding users to privileged groups, modifying permissions",
      severity: "critical",
      logPatterns: [
        /\b(net\s+localgroup\s+admin|usermod\s+-aG\s+(sudo|wheel|root))\b/i,
        /\badded\s+to\s+(admin|domain\s+admin|enterprise\s+admin|sudo|wheel)\s+group\b/i,
        /group\s+membership\s+(change|modif|add)/i,
      ],
      iocTypes: [],
      dataSources: ["auth"],
    },
    {
      id: "T1505.003", name: "Server Software Component: Web Shell",
      description: "Web shell installation on web servers",
      severity: "critical",
      logPatterns: [
        /\b(webshell|web\s+shell|c99|r57|b374k|china\s+chopper|asp\s+shell)\b/i,
        /\b(cmd|exec|system|passthru|shell_exec|eval)\s*\(/i,
        /\.(php|asp|aspx|jsp|jspx)\?.*\b(cmd|exec|command|pass)\b/i,
      ],
      iocTypes: ["hash", "url"],
      dataSources: ["web", "file"],
    },
  ],
  aiPrompt: `You are analyzing security logs for PERSISTENCE mechanisms (MITRE ATT&CK TA0003).
Look for: new services installed, registry run key modifications, startup folder changes, new user accounts (especially added to admin groups), SSH authorized_keys modifications, cron job additions, web shells, systemd service creation, DLL search order hijacking, bootkit/rootkit indicators.
Key indicators: modifications to autostart locations, new accounts with admin privileges, files written to web-accessible directories with script extensions.`,
};

// ── Tactic 6: Privilege Escalation (TA0004) ──────────────────────────────────

const privilegeEscalation: MitreTactic = {
  id: "TA0004",
  name: "Privilege Escalation",
  description: "Adversary trying to gain higher-level permissions",
  techniques: [
    {
      id: "T1548.001", name: "Abuse Elevation: Setuid and Setgid",
      description: "SUID/SGID binary abuse, sudo misconfigurations",
      severity: "critical",
      logPatterns: [
        /\b(sudo|su\s+-|pkexec|doas)\b.*\b(fail|denied|error|unauthorized)\b/i,
        /\bsudo\b.*\b(ALL|NOPASSWD)\b/i,
        /\bchmod\b.*[+]?[ugo]*s\b/i,
        /\bfind\b.*-perm.*4000/i,
        /privilege\s+(escalat|elevat)/i,
      ],
      iocTypes: [],
      dataSources: ["auth", "process"],
    },
    {
      id: "T1068", name: "Exploitation for Privilege Escalation",
      description: "Kernel exploits, local privilege escalation vulnerabilities",
      severity: "critical",
      logPatterns: [
        /\b(dirty\s*cow|dirty\s*pipe|polkit|pwnkit|pkexec|baron\s*samedit)\b/i,
        /\b(CVE-\d{4}-\d+).*\b(privesc|privilege|escalat|local\s+root)\b/i,
        /kernel.*\b(exploit|overflow|oob|use.after.free)\b/i,
      ],
      iocTypes: ["hash"],
      dataSources: ["process", "auth"],
    },
    {
      id: "T1078.003", name: "Valid Accounts: Local Accounts",
      description: "Use of local admin accounts, pass-the-hash with local accounts",
      severity: "high",
      logPatterns: [
        /\blocal\s+admin\b.*\b(login|logon|auth)\b/i,
        /\bpass.the.hash\b/i,
        /\bNTLM\b.*\b(relay|pass|forward)\b/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["auth"],
    },
    {
      id: "T1055", name: "Process Injection",
      description: "Code injected into legitimate processes (DLL injection, hollowing, shellcode)",
      severity: "critical",
      logPatterns: [
        /\b(process.inject|dll.inject|process.hollow|shellcode.inject)\b/i,
        /\b(CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|NtCreateThreadEx)\b/i,
        /\b(reflective.dll|reflective.injection)\b/i,
        /\b(process.doppelganging|atom.bombing|heaven.gate)\b/i,
      ],
      iocTypes: ["hash"],
      dataSources: ["process"],
    },
    {
      id: "T1134", name: "Access Token Manipulation",
      description: "Token impersonation, make-token, create process with token",
      severity: "high",
      logPatterns: [
        /\b(token.impersonat|SeImpersonatePrivilege|runas.*token|impersonateloggedonuser)\b/i,
        /\b(juicypotato|rottenpotato|sweetpotato|printspoofer|rogue.potato)\b/i,
        /\btoken.manipulat\b/i,
        /\b(ImpersonateNamedPipeClient|DuplicateToken)\b/i,
      ],
      iocTypes: [],
      dataSources: ["process", "auth"],
    },
  ],
  aiPrompt: `You are analyzing security logs for PRIVILEGE ESCALATION attempts (MITRE ATT&CK TA0004).
Look for: sudo/su abuse, SUID binary exploitation, kernel exploits (DirtyPipe, DirtyCow, PwnKit), token manipulation, UAC bypass, access token impersonation, pass-the-hash, group policy modification, exploit CVE references with local privilege escalation context.
Key indicators: unexpected sudo commands, failed privilege elevation attempts, new SUID binaries, processes running as SYSTEM/root that shouldn't be.`,
};

// ── Tactic 7: Defense Evasion (TA0005) ───────────────────────────────────────

const defenseEvasion: MitreTactic = {
  id: "TA0005",
  name: "Defense Evasion",
  description: "Adversary trying to avoid being detected",
  techniques: [
    {
      id: "T1070.001", name: "Indicator Removal: Clear Windows Event Logs",
      description: "Log tampering, clearing event logs, timestomping",
      severity: "critical",
      logPatterns: [
        /\b(wevtutil\s+cl|Clear-EventLog|auditpol\s+\/clear)\b/i,
        /event\s+log\s+(clear|delet|purg|wipe)/i,
        /\b(logrotate|truncate|shred)\b.*\/(var\/log|auth\.log|syslog|messages)/i,
        /\btimestomp\b/i,
        /\baudit\s+(log|trail)\s+(delet|clear|tamper|modif)\b/i,
      ],
      iocTypes: [],
      dataSources: ["process", "file"],
    },
    {
      id: "T1562.001", name: "Impair Defenses: Disable or Modify Tools",
      description: "Disabling AV, EDR, firewall, security tools",
      severity: "critical",
      logPatterns: [
        /\b(antivirus|av|edr|endpoint\s+protect|defender|firewall)\b.*\b(stop|disable|kill|uninstall|tamper)\b/i,
        /\bstop-service\b.*\b(windefend|msmpeng|sense|carbonblack|crowdstrike|sentinel)\b/i,
        /\b(iptables|ufw|firewalld)\b.*\b(flush|disable|stop)\b/i,
        /\bselinux\b.*\b(permissive|disabled)\b/i,
        /\bapparmor\b.*\b(disable|complain)\b/i,
      ],
      iocTypes: [],
      dataSources: ["process"],
    },
    {
      id: "T1027", name: "Obfuscated Files or Information",
      description: "Base64 encoding, XOR encryption, packed/obfuscated payloads",
      severity: "medium",
      logPatterns: [
        /\b(base64|b64decode|atob|frombase64)\b/i,
        /\b(certutil\s+.*-decode|openssl\s+enc)\b/i,
        /\b(packed|obfuscat|encrypt)\s+(payload|script|binary|file)\b/i,
      ],
      iocTypes: ["hash"],
      dataSources: ["file", "process"],
    },
    {
      id: "T1197", name: "BITS Jobs",
      description: "Abuse of Windows Background Intelligent Transfer Service for persistence or exfiltration",
      severity: "medium",
      logPatterns: [
        /\b(bitsadmin|bits\s+job|Start-BitsTransfer)\b/i,
        /\bBITS\b.*\b(persist|download|upload|transfer)\b/i,
        /\bqmgr\.db\b/i,
      ],
      iocTypes: ["url"],
      dataSources: ["process", "file"],
    },
    {
      // T1218 System Binary Proxy Execution (LOLBAS) is a DEFENSE EVASION technique
      // (TA0005) in ATT&CK — the whole point of proxying execution through a
      // trusted/signed system binary is to EVADE detection, not merely to run code.
      // It was previously mis-filed under Execution (TA0002), so matchMitrePatterns
      // stamped mitreTacticId TA0002 on auto-tagged alerts and the offense kill-chain
      // (via lib/killChain's technique→tactic map) placed the 30+ out-of-box T1218
      // rules in the wrong phase. This matches the authoritative MITRE_FRAMEWORK
      // catalog (mitreCoverageRoutes), which already lists T1218 under TA0005.
      id: "T1218", name: "System Binary Proxy Execution (LOLBAS)",
      description: "Abuse of trusted Windows binaries (mshta, rundll32, regsvr32, certutil, bitsadmin) to proxy execution of malicious code and evade defenses",
      severity: "high",
      logPatterns: [
        /\b(mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript)\b.*\b(http|ftp|\\\\)\b/i,
        /\bcertutil\b.*-urlcache\b/i,
        /\bregsvr32\b.*\/s\b.*\/n\b.*\/u\b/i,
        /\bmshta\.exe\b.*\b(vbscript|javascript)\b/i,
        /\bbitsadmin\b.*\/(transfer|download|addfile)\b/i,
      ],
      iocTypes: ["url", "hash"],
      dataSources: ["process"],
    },
  ],
  aiPrompt: `You are analyzing security logs for DEFENSE EVASION activity (MITRE ATT&CK TA0005).
Look for: log clearing (wevtutil cl, Clear-EventLog), AV/EDR disabled, firewall rule modifications, timestomping, process injection, rootkit indicators, obfuscated scripts (Base64, XOR), masquerading (renamed system binaries), AMSI bypass, indicator removal from hosts.
Key indicators: security tool services stopped, event logs cleared, audit policies changed, files with double extensions, execution from unusual paths.`,
};

// ── Tactic 8: Credential Access (TA0006) ─────────────────────────────────────

const credentialAccess: MitreTactic = {
  id: "TA0006",
  name: "Credential Access",
  description: "Adversary trying to steal account names and passwords",
  techniques: [
    {
      id: "T1110", name: "Brute Force",
      description: "Password spraying, credential stuffing, brute force attacks",
      severity: "high",
      logPatterns: [
        /\b(brute\s*force|password\s*spray|credential\s*stuff)\b/i,
        /\bfailed\s+(login|logon|auth|password)\b/i,
        /\b(multiple|repeated|excessive)\s+(failed|invalid)\s+(login|logon|auth|password)\b/i,
        /\baccount\s+lock(ed|out)\b/i,
        /\b(\d{3,})\s+failed\s+(login|auth)/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["auth"],
    },
    {
      id: "T1003.001", name: "OS Credential Dumping: LSASS Memory",
      description: "Mimikatz, LSASS dump, credential extraction from memory",
      severity: "critical",
      logPatterns: [
        /\b(mimikatz|sekurlsa|lsadump|kerberos::list|dpapi::)\b/i,
        /\blsass\b.*\b(dump|access|read|open|inject|memory)\b/i,
        /\b(procdump|comsvcs\.dll|MiniDump)\b.*\blsass\b/i,
        /\b(hashdump|fgdump|pwdump|gsecdump|wce)\b/i,
      ],
      iocTypes: ["hash"],
      dataSources: ["process"],
    },
    {
      id: "T1003.008", name: "OS Credential Dumping: /etc/shadow",
      description: "Linux credential file access, password hash extraction",
      severity: "critical",
      logPatterns: [
        /\b(cat|less|more|head|tail|vi|vim|nano|cp)\b.*\/(etc\/shadow|etc\/passwd|etc\/master\.passwd)/i,
        /\bunshadow\b/i,
        /\bjohn\b.*\b(shadow|passwd|hash)\b/i,
        /\bhashcat\b/i,
      ],
      iocTypes: [],
      dataSources: ["file", "process"],
    },
    {
      id: "T1558.003", name: "Steal or Forge Kerberos Tickets: Kerberoasting",
      description: "Kerberos ticket attacks, golden ticket, silver ticket",
      severity: "critical",
      logPatterns: [
        /\b(kerberoast|asreproast|golden\s*ticket|silver\s*ticket|overpass.the.hash)\b/i,
        /\bGetUserSPNs\b/i,
        /\b(rubeus|impacket.*GetNPUsers|getTGT)\b/i,
        /TGS\s+request.*RC4/i,
      ],
      iocTypes: [],
      dataSources: ["auth"],
    },
    {
      id: "T1110.003", name: "Brute Force: Password Spraying",
      description: "Single password tried against many accounts to avoid lockout",
      severity: "high",
      logPatterns: [
        /\b(password.spray|pass.spray|spray.*password)\b/i,
        /\b(kerbrute|sprayhound|goSpray|ruler.*spray)\b/i,
        /\bfailed.*login\b.*\b(multiple.accounts|many.users)\b/i,
        /\bsingle.source.*\b(different.users|multiple.accounts)\b/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["auth"],
    },
    {
      id: "T1040", name: "Network Sniffing",
      description: "Network traffic capture using tcpdump, Wireshark, or similar tools for credential theft",
      severity: "high",
      logPatterns: [
        /\b(tcpdump|wireshark|tshark|dumpcap|tcpflow|ngrep|dsniff|ettercap|responder)\b/i,
        /\b(network\s+sniff|packet\s+capture|promiscuous\s+mode)\b/i,
        /\bpcap\b.*\b(credential|password|auth)\b/i,
      ],
      iocTypes: [],
      dataSources: ["process", "network"],
    },
  ],
  aiPrompt: `You are analyzing security logs for CREDENTIAL ACCESS attempts (MITRE ATT&CK TA0006).
Look for: brute force attacks, password spraying (same password many users), credential dumping (Mimikatz, LSASS access, /etc/shadow read), Kerberoasting, keylogging indicators, credential files accessed, DCSync attacks, NTDS.dit extraction.
Key indicators: many failed logins from one IP, LSASS process access, /etc/shadow or SAM file access, Kerberos TGS requests with RC4 encryption, credential files in temp directories.`,
};

// ── Tactic 9: Discovery (TA0007) ─────────────────────────────────────────────

const discovery: MitreTactic = {
  id: "TA0007",
  name: "Discovery",
  description: "Adversary trying to figure out your environment",
  techniques: [
    {
      id: "T1087", name: "Account Discovery",
      description: "Enumerating user accounts, groups, permissions",
      severity: "medium",
      logPatterns: [
        /\b(net\s+user|net\s+localgroup|net\s+group|wmic\s+useraccount)\b/i,
        /\b(whoami|id|groups)\s*[\/\\]/i,
        /\b(Get-ADUser|Get-ADGroup|Get-LocalUser|dsquery\s+user)\b/i,
        /\b(cat|less)\s+\/etc\/passwd\b/i,
      ],
      iocTypes: [],
      dataSources: ["process", "auth"],
    },
    {
      id: "T1082", name: "System Information Discovery",
      description: "Collecting system information, OS version, hardware details",
      severity: "low",
      logPatterns: [
        /\b(systeminfo|uname\s+-a|cat\s+\/etc\/os-release|hostnamectl)\b/i,
        /\b(wmic\s+(os|cpu|memorychip)|Get-ComputerInfo)\b/i,
        /\b(lscpu|lshw|dmidecode|inxi)\b/i,
      ],
      iocTypes: [],
      dataSources: ["process"],
    },
    {
      id: "T1046", name: "Network Service Discovery",
      description: "Internal network scanning, service detection",
      severity: "medium",
      logPatterns: [
        /\b(arp\s+-a|netstat\s+-[antup]|ss\s+-[antup])\b/i,
        /\b(nmap|masscan)\b.*\b(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/i,
        /internal.*\b(scan|probe|discover)\b/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["network", "process"],
    },
    {
      id: "T1057", name: "Process Discovery",
      description: "Listing running processes to find security tools or target processes",
      severity: "low",
      logPatterns: [
        /\b(tasklist|ps\s+aux|ps\s+-ef|Get-Process|pgrep)\b/i,
        /\b(wmic\s+process\s+list|Get-WmiObject.*Win32_Process)\b/i,
        /\benumerat.*process\b/i,
      ],
      iocTypes: [],
      dataSources: ["process"],
    },
    {
      id: "T1083", name: "File and Directory Discovery",
      description: "Enumerating files and directories to locate sensitive data",
      severity: "low",
      logPatterns: [
        /\b(dir\s+\/s|ls\s+-laR|find\s+\/\s+-name|tree\s+\/f)\b/i,
        /\b(Get-ChildItem|gci)\b.*-Recurse\b/i,
        /\bfind\b.*\b(\.pem|\.key|\.pfx|\.p12|password|secret|credential)\b/i,
      ],
      iocTypes: [],
      dataSources: ["file", "process"],
    },
  ],
  aiPrompt: `You are analyzing security logs for DISCOVERY activity (MITRE ATT&CK TA0007).
Look for: account enumeration (net user, whoami, id), system info gathering (systeminfo, uname), network scanning of internal ranges, AD enumeration (BloodHound, PowerView), share enumeration, permission checks, process listing, security software discovery.
Key indicators: rapid succession of discovery commands, enumeration of multiple systems, AD query patterns that indicate reconnaissance.`,
};

// ── Tactic 10: Lateral Movement (TA0008) ─────────────────────────────────────

const lateralMovement: MitreTactic = {
  id: "TA0008",
  name: "Lateral Movement",
  description: "Adversary trying to move through your environment",
  techniques: [
    {
      id: "T1021.001", name: "Remote Services: RDP",
      description: "Lateral movement via Remote Desktop Protocol",
      severity: "high",
      logPatterns: [
        /\bRDP\b.*\b(lateral|internal|pivot)\b/i,
        /\b(mstsc|xfreerdp|rdesktop)\b/i,
        /remote\s+desktop.*\b(internal|10\.|192\.168\.|172\.)/i,
        /\b3389\b.*\b(connect|established)\b/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["auth", "network"],
    },
    {
      id: "T1021.002", name: "Remote Services: SMB/Windows Admin Shares",
      description: "Movement via SMB shares (C$, ADMIN$, IPC$)",
      severity: "high",
      logPatterns: [
        /\b(psexec|smbexec|wmiexec|atexec)\b/i,
        /\b(net\s+use|New-PSDrive)\b.*\b(C\$|ADMIN\$|IPC\$)\b/i,
        /\bSMB\b.*\b(lateral|admin\s*share|C\$|ADMIN\$)\b/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["network", "auth"],
    },
    {
      id: "T1021.004", name: "Remote Services: SSH",
      description: "Lateral movement via SSH, SSH tunneling",
      severity: "medium",
      logPatterns: [
        /\bssh\b.*\b(tunnel|forward|proxy|-[LRD]\s)/i,
        /\bssh\b.*\b(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)\b/i,
        /\bAccepted\s+(password|publickey)\s+for\b/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["auth", "network"],
    },
    {
      id: "T1550.002", name: "Use Alternate Auth: Pass the Hash",
      description: "NTLM hash reuse for authentication without knowing the password",
      severity: "critical",
      logPatterns: [
        /\bpass.the.hash\b/i,
        /\bNTLM\s+(relay|pass|forward|auth)\b/i,
        /\b(pth-winexe|pth-smbclient|pth-rpcclient)\b/i,
        /logon\s+type\s+3.*NTLM/i,
      ],
      iocTypes: ["ip"],
      dataSources: ["auth"],
    },
  ],
  aiPrompt: `You are analyzing security logs for LATERAL MOVEMENT (MITRE ATT&CK TA0008).
Look for: RDP between internal hosts, PsExec/SMBExec usage, admin share access (C$, ADMIN$), SSH tunneling, pass-the-hash/pass-the-ticket, WMI remote execution, WinRM sessions, internal SSH connections between servers that don't normally communicate.
Key indicators: authentication to multiple hosts in sequence, admin share access, service installation on remote hosts, unusual RDP connections between workstations.`,
};

// ── Tactic 11: Collection (TA0009) ───────────────────────────────────────────

const collection: MitreTactic = {
  id: "TA0009",
  name: "Collection",
  description: "Adversary trying to gather data of interest",
  techniques: [
    {
      id: "T1560", name: "Archive Collected Data",
      description: "Data staging, compression, archiving before exfiltration",
      severity: "medium",
      logPatterns: [
        /\b(7z|zip|rar|tar)\b.*\b(compress|archive|password)\b/i,
        /\b(staging|stage)\s+(area|directory|folder)\b/i,
        /large\s+(file|archive)\s+creat/i,
      ],
      iocTypes: [],
      dataSources: ["file", "process"],
    },
    {
      id: "T1114", name: "Email Collection",
      description: "Mailbox access, email forwarding rules, PST export",
      severity: "high",
      logPatterns: [
        /\b(mailbox|inbox)\s+(access|export|download|forward)\b/i,
        /\b(pst|ost)\s+(export|copy|download)\b/i,
        /\bemail\s+(forward|redirect)\s+rule\b/i,
        /\bNew-InboxRule\b/i,
      ],
      iocTypes: ["email"],
      dataSources: ["email", "auth"],
    },
  ],
  aiPrompt: `You are analyzing security logs for COLLECTION activity (MITRE ATT&CK TA0009).
Look for: data archiving/compression, email collection (PST export, mailbox rules), screenshot capture, keylogging, clipboard data, database dumps, file staging in temp directories, automated collection scripts.
Key indicators: large archive creation, email forwarding rules, database export commands, bulk file copying.`,
};

// ── Tactic 12: Command and Control (TA0011) ──────────────────────────────────

const commandAndControl: MitreTactic = {
  id: "TA0011",
  name: "Command and Control",
  description: "Adversary trying to communicate with compromised systems",
  techniques: [
    {
      id: "T1071.001", name: "Application Layer Protocol: Web Protocols",
      description: "C2 over HTTP/HTTPS, beaconing patterns",
      severity: "high",
      logPatterns: [
        /\b(beacon|c2|command.and.control|callback)\b/i,
        /\b(cobalt\s*strike|meterpreter|empire|covenant|sliver)\s*(beacon|agent|session)\b/i,
        /periodic[^\n]{0,120}\b(connect|request|beacon)\b[^\n]{0,120}\b(interval|timer)\b/i,
        /\bDNS\s+over\s+HTTPS\b/i,
      ],
      iocTypes: ["ip", "domain", "url"],
      dataSources: ["network", "dns"],
    },
    {
      id: "T1071.004", name: "Application Layer Protocol: DNS",
      description: "DNS tunneling, C2 over DNS",
      severity: "high",
      logPatterns: [
        /\bdns\s*(tunnel|exfil|covert|c2)\b/i,
        /\b(iodine|dnscat|dns2tcp|DNSExfiltrator)\b/i,
        /unusually\s+(long|large)\s+dns\s+(query|request|record)/i,
        /\bTXT\b\s+record.*\b(base64|encoded|long)\b/i,
      ],
      iocTypes: ["domain"],
      dataSources: ["dns"],
    },
    {
      id: "T1573", name: "Encrypted Channel",
      description: "Non-standard encrypted communications, custom encryption",
      severity: "medium",
      logPatterns: [
        /\b(non-standard|unusual|custom)\s+(encrypt|tls|ssl)\b/i,
        /\bself-signed\s+cert\b/i,
        /\b(suspicious|unknown|malicious)\s+(ssl|tls)\s+cert\b/i,
        /JA3\s+hash.*\b(known|malicious|suspicious)\b/i,
      ],
      iocTypes: ["ip", "domain"],
      dataSources: ["network"],
    },
    {
      id: "T1219", name: "Remote Access Software",
      description: "Unauthorized use of commercial remote access tools (TeamViewer, AnyDesk, etc.) for C2",
      severity: "medium",
      logPatterns: [
        /\b(teamviewer|anydesk|logmein|gotomypc|screenconnect|connectwise|netsupport|radmin|dameware|ultraviewer)\b/i,
        /\b(remote.access.tool|rat\s+detected|remote.admin.tool)\b/i,
        /\bunauthorized.*remote.*access\b/i,
      ],
      iocTypes: ["ip", "domain"],
      dataSources: ["network", "process"],
    },
    {
      id: "T1090", name: "Proxy",
      description: "Use of proxies, Tor, or compromised systems to mask C2 traffic",
      severity: "high",
      logPatterns: [
        /\b(tor|onion)\b.*\b(connect|access|traffic|network)\b/i,
        /\b(socks4|socks5|proxy.*tunnel|chisel|ligolo|rpivot|frp)\b/i,
        /\bmulti.*hop.*proxy\b/i,
        /\b(connect.*tor2web|\.onion\s+resolv)\b/i,
      ],
      iocTypes: ["ip", "domain"],
      dataSources: ["network"],
    },
  ],
  aiPrompt: `You are analyzing security logs for COMMAND AND CONTROL activity (MITRE ATT&CK TA0011).
Look for: beaconing patterns (regular interval connections), DNS tunneling (long DNS queries, high volume TXT records), known C2 frameworks (Cobalt Strike, Meterpreter), non-standard port usage, DGA domains (algorithmically generated), encrypted channels with self-signed certs, data encoded in DNS queries.
Key indicators: regular HTTP/HTTPS callbacks at fixed intervals, abnormally long DNS queries, high DNS query volume to single domain, connections to known bad IPs/domains, JA3 fingerprints matching known C2.`,
};

// ── Tactic 13: Exfiltration (TA0010) ─────────────────────────────────────────

const exfiltration: MitreTactic = {
  id: "TA0010",
  name: "Exfiltration",
  description: "Adversary trying to steal data",
  techniques: [
    {
      id: "T1048", name: "Exfiltration Over Alternative Protocol",
      description: "Data exfiltration via DNS, ICMP, or non-standard protocols",
      severity: "critical",
      logPatterns: [
        /\bdata\s+(exfil|leak|theft|loss|transfer)\b/i,
        /\blarge\s+(upload|transfer|outbound)\b.*\b(external|internet|cloud)\b/i,
        /\b(icmp|dns)\s+(tunnel|exfil|covert)\b/i,
        /outbound.*\b(\d{3,})\s*(MB|GB)\b/i,
      ],
      iocTypes: ["ip", "domain"],
      dataSources: ["network"],
    },
    {
      id: "T1567", name: "Exfiltration Over Web Service",
      description: "Data sent to cloud storage, pastebin, file sharing services",
      severity: "high",
      logPatterns: [
        /\b(mega\.nz|pastebin|dropbox|drive\.google|onedrive|wetransfer|anonfiles|gofile)\b/i,
        /\bupload[^\n]{0,120}\b(cloud|external|public)\b[^\n]{0,120}\b(storage|share|bucket)\b/i,
        /\blarge\s+file\s+upload\b/i,
      ],
      iocTypes: ["url", "domain"],
      dataSources: ["network", "web"],
    },
  ],
  aiPrompt: `You are analyzing security logs for DATA EXFILTRATION (MITRE ATT&CK TA0010).
Look for: large outbound data transfers, uploads to cloud storage (Mega, Dropbox, Google Drive), DNS exfiltration, data sent to pastebin-like services, unusual protocol usage for data transfer, FTP/SCP to external IPs, data sent via email attachments to personal accounts.
Key indicators: sudden spike in outbound traffic, large file uploads, connections to known file-sharing services, data compression before transfer.`,
};

// ── Tactic 14: Impact (TA0040) ───────────────────────────────────────────────

const impact: MitreTactic = {
  id: "TA0040",
  name: "Impact",
  description: "Adversary trying to manipulate, interrupt, or destroy systems and data",
  techniques: [
    {
      id: "T1486", name: "Data Encrypted for Impact",
      description: "Ransomware encryption, mass file encryption",
      severity: "critical",
      logPatterns: [
        /\b(ransomware|ransom|encrypt|crypt|locked)\b/i,
        /\b(wannacry|petya|notpetya|ryuk|conti|lockbit|blackcat|revil|clop|hive|akira|play)\b/i,
        /mass\s+file\s+(encrypt|rename|modify)/i,
        /\.(encrypted|locked|crypt|enc|ransom)\s+extension/i,
        /ransom\s+note/i,
      ],
      iocTypes: ["hash"],
      dataSources: ["file"],
    },
    {
      id: "T1485", name: "Data Destruction",
      description: "Wiping data, deleting backups, destroying systems",
      severity: "critical",
      logPatterns: [
        /\b(rm\s+-rf\s+\/|format\s+c:|diskpart.*clean|dd\s+if=\/dev\/zero)\b/i,
        /\b(wipe|destroy|delete|remove)\s+(all|backup|data|database|volume)\b/i,
        /\bvssadmin\s+delete\s+shadows\b/i,
        /\bbcdedit\b.*\b(recoveryenabled\s+no)\b/i,
        /\bwbadmin\s+delete\b/i,
      ],
      iocTypes: [],
      dataSources: ["process", "file"],
    },
    {
      id: "T1489", name: "Service Stop",
      description: "Stopping critical services to cause disruption",
      severity: "high",
      logPatterns: [
        /\b(net\s+stop|systemctl\s+stop|service[^\n]{0,80}stop)\b[^\n]{0,120}\b(sql|database|web|http|exchange|backup)\b/i,
        /critical\s+service\s+(stop|down|fail|crash)/i,
        /\bdenial\s+of\s+service\b/i,
      ],
      iocTypes: [],
      dataSources: ["process"],
    },
    {
      id: "T1496", name: "Resource Hijacking",
      description: "Cryptomining malware hijacking CPU/GPU resources",
      severity: "medium",
      logPatterns: [
        /\b(xmrig|monero|cryptominer|coinminer|stratum\+tcp|mining\.pool|nicehash)\b/i,
        /\b(cpu.*100%|high\s+cpu.*unusual|resource.*exhausted)\b/i,
        /\b(masscan|cryptonight|ethash|randomx)\b/i,
        /\bcryptojack\b/i,
      ],
      iocTypes: ["ip", "domain"],
      dataSources: ["process", "network"],
    },
  ],
  aiPrompt: `You are analyzing security logs for IMPACT activity (MITRE ATT&CK TA0040).
Look for: ransomware indicators (mass encryption, ransom notes, known ransomware families), data destruction (rm -rf, format, dd, vssadmin delete shadows), service disruption (stopping critical services), disk wiping, backup deletion, defacement, resource hijacking (cryptomining).
Key indicators: mass file renaming with unusual extensions, shadow copy deletion, backup service disruption, critical service crashes.`,
};

// ── Export all tactics ───────────────────────────────────────────────────────

export const MITRE_TACTICS: MitreTactic[] = [
  reconnaissance,
  resourceDevelopment,
  initialAccess,
  execution,
  persistence,
  privilegeEscalation,
  defenseEvasion,
  credentialAccess,
  discovery,
  lateralMovement,
  collection,
  commandAndControl,
  exfiltration,
  impact,
];

// ── Flat list of all techniques (for rule matching) ──────────────────────────

export const ALL_TECHNIQUES: MitreTechnique[] = MITRE_TACTICS.flatMap(t => t.techniques);

// ── Combined AI system prompt (for general analysis) ─────────────────────────

export const COMPREHENSIVE_THREAT_PROMPT = `You are an expert cybersecurity analyst for ExSIEM, an enterprise SIEM platform.
Analyze the provided security logs for threats across ALL MITRE ATT&CK tactics:

${MITRE_TACTICS.map(t => `- ${t.name} (${t.id}): ${t.description}`).join("\n")}

For each threat found, return JSON:
{
  "threats": [
    {
      "title": "Brief threat description",
      "description": "Detailed analysis with evidence",
      "category": "threat_detection",
      "severity": "critical|high|medium|low",
      "confidence": "0-100 as string",
      "threatScore": "0-10 as string",
      "iocCount": 0,
      "mispTags": ["mitre-tactic-id", "technique-id", "relevant-tags"],
      "mitreTacticId": "TA0001",
      "mitreTechniqueId": "T1566.001"
    }
  ]
}

Focus on actionable intelligence. Minimize false positives. Include specific log evidence in descriptions.
If no threats are found, return {"threats": []}.`;

// ── Rule-based MITRE matching (used when AI is unavailable) ──────────────────

export function matchMitrePatterns(message: string): {
  technique: MitreTechnique;
  tactic: MitreTactic;
}[] {
  const matches: { technique: MitreTechnique; tactic: MitreTactic }[] = [];

  // Cap the input length. These logPatterns run on the synchronous ingest hot path over
  // attacker-controlled log messages (up to 64 KB); several use multi-segment `A.*B.*C`
  // shapes that are super-linear, so an uncapped message could wedge ingest for all
  // tenants. A MITRE marker appears within 4 KB.
  const text = message.length > 4096 ? message.slice(0, 4096) : message;

  for (const tactic of MITRE_TACTICS) {
    for (const technique of tactic.techniques) {
      for (const pattern of technique.logPatterns) {
        if (pattern.test(text)) {
          matches.push({ technique, tactic });
          break; // One match per technique is enough
        }
      }
    }
  }

  return matches;
}

// ── Extract IOCs from a log message ──────────────────────────────────────────

const IOC_PATTERNS = {
  ip: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b/g,
  domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|info|biz|xyz|top|cc|ru|cn|tk|ml|ga|cf|gq|pw|su|onion)\b/gi,
  md5: /\b[a-f0-9]{32}\b/gi,
  sha1: /\b[a-f0-9]{40}\b/gi,
  sha256: /\b[a-f0-9]{64}\b/gi,
  url: /https?:\/\/[^\s"'<>]+/gi,
  email: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g,
  cve: /CVE-\d{4}-\d{4,}/gi,
};

// Types whose values are case-insensitive by definition — normalize before
// deduping so the SAME hash/domain/CVE in different casing (common when tools
// emit hashes UPPERCASE) doesn't survive as two distinct IOCs and double-count.
// URL and email are left as-is (paths and local-parts are case-sensitive).
const CASE_INSENSITIVE_IOC = new Set(["domain", "md5", "sha1", "sha256", "cve"]);

export function extractIOCs(message: string): Record<string, string[]> {
  const iocs: Record<string, string[]> = {};
  for (const [type, pattern] of Object.entries(IOC_PATTERNS)) {
    const found = message.match(pattern);
    if (found && found.length > 0) {
      // Deduplicate (case-insensitively for hash/domain/CVE types)
      const normalized = CASE_INSENSITIVE_IOC.has(type) ? found.map(f => f.toLowerCase()) : found;
      iocs[type] = [...new Set(normalized)];
    }
  }
  return iocs;
}
