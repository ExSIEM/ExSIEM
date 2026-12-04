/**
 * test-atomic-redteam.ts
 *
 * Fetches real Atomic Red Team (Red Canary) YAML data from GitHub for each
 * MITRE technique in our SIEM rules, uses those real attack commands as log
 * data, and tests all 1800 correlation rules against them.
 *
 * Run: DATABASE_URL=postgresql://dummy npx tsx scripts/dev/test-atomic-redteam.ts
 */

import { execSync } from "child_process";
import * as fs from "fs";
import * as path from "path";
import * as os from "os";
import { OUT_OF_BOX_RULES } from "../../server/outOfBoxRules.js";

// ── Rule evaluator ─────────────────────────────────────────────────────────────

const REDOS_CHECKS = [
  /(\+|\*|\{[0-9,]+\})[+*?]/,
  /\([^)]*(\+|\*)[^)]*\)(\+|\*|\?)/,
];

function safeRegex(pattern: string): RegExp | null {
  if (!pattern || pattern.length > 2000) return null;
  const cleaned = pattern.replace(/^\(\?[imsx]+\)/i, "");
  if (REDOS_CHECKS.some((c) => c.test(cleaned))) return null;
  try {
    return new RegExp(cleaned, "i");
  } catch {
    return null;
  }
}

function evalRule(log: Record<string, string>, rule: any): boolean {
  return (rule.conditions as any[]).every((c: any) => {
    const val = String(log[c.field ?? "message"] ?? log.message ?? "");
    switch (c.operator ?? "contains") {
      case "contains":
        return val.toLowerCase().includes(c.value.toLowerCase());
      case "equals":
      case "eq":
        return val === c.value;
      case "not_contains":
        return !val.toLowerCase().includes(c.value.toLowerCase());
      case "regex":
        return safeRegex(c.value)?.test(val) ?? false;
      default:
        return val.toLowerCase().includes(c.value.toLowerCase());
    }
  });
}

// ── MITRE technique names (for display) ──────────────────────────────────────

const TECHNIQUE_NAMES: Record<string, string> = {
  "T1003":      "OS Credential Dumping",
  "T1003.001":  "LSASS Memory",
  "T1003.002":  "Security Account Manager",
  "T1003.003":  "NTDS",
  "T1003.004":  "LSA Secrets",
  "T1003.005":  "Cached Domain Credentials",
  "T1003.006":  "DCSync",
  "T1003.007":  "Proc Filesystem",
  "T1003.008":  "/etc/passwd and /etc/shadow",
  "T1005":      "Data from Local System",
  "T1008":      "Fallback Channels",
  "T1011":      "Exfiltration Over Other Network Medium",
  "T1014":      "Rootkit",
  "T1016":      "System Network Configuration Discovery",
  "T1018":      "Remote System Discovery",
  "T1021.001":  "Remote Desktop Protocol",
  "T1021.002":  "SMB/Windows Admin Shares",
  "T1027":      "Obfuscated Files or Information",
  "T1029":      "Scheduled Transfer",
  "T1036":      "Masquerading",
  "T1040":      "Network Sniffing",
  "T1041":      "Exfiltration Over C2 Channel",
  "T1046":      "Network Service Discovery",
  "T1047":      "Windows Management Instrumentation",
  "T1048":      "Exfiltration Over Alternative Protocol",
  "T1049":      "System Network Connections Discovery",
  "T1052":      "Exfiltration Over Physical Medium",
  "T1053.005":  "Scheduled Task",
  "T1055":      "Process Injection",
  "T1055.001":  "Dynamic-link Library Injection",
  "T1055.003":  "Thread Execution Hijacking",
  "T1056":      "Input Capture",
  "T1057":      "Process Discovery",
  "T1059.001":  "PowerShell",
  "T1059.003":  "Windows Command Shell",
  "T1059.004":  "Unix Shell",
  "T1059.005":  "Visual Basic",
  "T1059.006":  "Python",
  "T1068":      "Exploitation for Privilege Escalation",
  "T1069.002":  "Domain Groups",
  "T1070.001":  "Clear Windows Event Logs",
  "T1070.002":  "Clear Linux or Mac System Logs",
  "T1070.003":  "Clear Command History",
  "T1070.004":  "File Deletion",
  "T1071.001":  "Web Protocols",
  "T1071.004":  "DNS",
  "T1074":      "Data Staged",
  "T1078":      "Valid Accounts",
  "T1078.001":  "Default Accounts",
  "T1078.003":  "Local Accounts",
  "T1082":      "System Information Discovery",
  "T1083":      "File and Directory Discovery",
  "T1087.002":  "Domain Account",
  "T1090":      "Proxy",
  "T1095":      "Non-Application Layer Protocol",
  "T1098":      "Account Manipulation",
  "T1102":      "Web Service",
  "T1105":      "Ingress Tool Transfer",
  "T1110":      "Brute Force",
  "T1110.001":  "Password Guessing",
  "T1110.003":  "Password Spraying",
  "T1112":      "Modify Registry",
  "T1113":      "Screen Capture",
  "T1114":      "Email Collection",
  "T1119":      "Automated Collection",
  "T1133":      "External Remote Services",
  "T1134":      "Access Token Manipulation",
  "T1135":      "Network Share Discovery",
  "T1136.001":  "Local Account",
  "T1140":      "Deobfuscate/Decode Files or Information",
  "T1176":      "Browser Extensions",
  "T1189":      "Drive-by Compromise",
  "T1190":      "Exploit Public-Facing Application",
  "T1195":      "Supply Chain Compromise",
  "T1197":      "BITS Jobs",
  "T1199":      "Trusted Relationship",
  "T1201":      "Password Policy Discovery",
  "T1202":      "Indirect Command Execution",
  "T1203":      "Exploitation for Client Execution",
  "T1204":      "User Execution",
  "T1207":      "Rogue Domain Controller",
  "T1210":      "Exploitation of Remote Services",
  "T1213":      "Data from Information Repositories",
  "T1217":      "Browser Information Discovery",
  "T1218.004":  "InstallUtil",
  "T1218.005":  "Mshta",
  "T1218.007":  "Msiexec",
  "T1218.008":  "Odbcconf",
  "T1218.009":  "Regsvcs/Regasm",
  "T1218.010":  "Regsvr32",
  "T1218.011":  "Rundll32",
  "T1482":      "Domain Trust Discovery",
  "T1484":      "Domain Policy Modification",
  "T1485":      "Data Destruction",
  "T1486":      "Data Encrypted for Impact",
  "T1489":      "Service Stop",
  "T1490":      "Inhibit System Recovery",
  "T1491":      "Defacement",
  "T1495":      "Firmware Corruption",
  "T1496":      "Resource Hijacking",
  "T1497":      "Virtualization/Sandbox Evasion",
  "T1498":      "Network Denial of Service",
  "T1499":      "Endpoint Denial of Service",
  "T1505.003":  "Web Shell",
  "T1518":      "Software Discovery",
  "T1525":      "Implant Internal Image",
  "T1526":      "Cloud Service Discovery",
  "T1528":      "Steal Application Access Token",
  "T1529":      "System Shutdown/Reboot",
  "T1530":      "Data from Cloud Storage Object",
  "T1531":      "Account Access Removal",
  "T1537":      "Transfer Data to Cloud Account",
  "T1539":      "Steal Web Session Cookie",
  "T1542":      "Pre-OS Boot",
  "T1543":      "Create or Modify System Process",
  "T1543.003":  "Windows Service",
  "T1546":      "Event Triggered Execution",
  "T1546.003":  "Windows Management Instrumentation Event Subscription",
  "T1547":      "Boot or Logon Autostart Execution",
  "T1547.001":  "Registry Run Keys / Startup Folder",
  "T1548":      "Abuse Elevation Control Mechanism",
  "T1548.002":  "Bypass User Account Control",
  "T1550":      "Use Alternate Authentication Material",
  "T1550.002":  "Pass the Hash",
  "T1552":      "Unsecured Credentials",
  "T1553":      "Subvert Trust Controls",
  "T1555":      "Credentials from Password Stores",
  "T1556":      "Modify Authentication Process",
  "T1557":      "Adversary-in-the-Middle",
  "T1558":      "Steal or Forge Kerberos Tickets",
  "T1559":      "Inter-Process Communication",
  "T1560.001":  "Archive via Utility",
  "T1561":      "Disk Wipe",
  "T1562.001":  "Disable or Modify Tools",
  "T1562.004":  "Disable or Modify System Firewall",
  "T1565":      "Data Manipulation",
  "T1566":      "Phishing",
  "T1567":      "Exfiltration Over Web Service",
  "T1568":      "Dynamic Resolution",
  "T1569.002":  "Service Execution",
  "T1571":      "Non-Standard Port",
  "T1572":      "Protocol Tunneling",
  "T1573":      "Encrypted Channel",
  "T1574":      "Hijack Execution Flow",
  "T1574.001":  "DLL Search Order Hijacking",
  "T1574.002":  "DLL Side-Loading",
  "T1578":      "Modify Cloud Compute Infrastructure",
  "T1580":      "Cloud Infrastructure Discovery",
};

// ── Technique list ─────────────────────────────────────────────────────────────

const PRIORITY_TECHNIQUES = [
  "T1003", "T1003.001", "T1003.002", "T1003.003",
  "T1005", "T1021.001", "T1021.002", "T1027", "T1046", "T1047", "T1048",
  "T1053.005", "T1055", "T1059.001", "T1059.003", "T1068", "T1070.001",
  "T1071.001", "T1074", "T1078", "T1082", "T1087.002", "T1098", "T1105",
  "T1110", "T1110.001", "T1110.003", "T1112", "T1134", "T1136.001",
  "T1190", "T1197", "T1218.010", "T1218.011", "T1484", "T1485", "T1486",
  "T1489", "T1490", "T1496", "T1505.003", "T1529", "T1530", "T1543.003",
  "T1546.003", "T1547.001", "T1548.002", "T1550.002", "T1552", "T1557",
  "T1558", "T1560.001", "T1562.001", "T1562.004", "T1566", "T1569.002",
  "T1574.001", "T1574.002",
];

const SECONDARY_TECHNIQUES = [
  "T1008", "T1011", "T1014", "T1016", "T1018", "T1029", "T1036", "T1040",
  "T1041", "T1049", "T1052", "T1055.001", "T1055.003", "T1056", "T1057",
  "T1059.004", "T1059.005", "T1059.006", "T1069.002", "T1070.002",
  "T1070.003", "T1070.004", "T1071.004", "T1078.001", "T1078.003", "T1083",
  "T1090", "T1095", "T1102", "T1113", "T1114", "T1119", "T1133", "T1135",
  "T1140", "T1176", "T1189", "T1195", "T1199", "T1201", "T1202", "T1203",
  "T1204", "T1207", "T1210", "T1213", "T1217", "T1218.004", "T1218.005",
  "T1218.007", "T1218.008", "T1218.009", "T1482", "T1491", "T1495",
  "T1497", "T1498", "T1499", "T1518", "T1525", "T1526", "T1528", "T1531",
  "T1537", "T1539", "T1542", "T1543", "T1546", "T1547", "T1548", "T1550",
  "T1553", "T1555", "T1556", "T1559", "T1561", "T1565", "T1567", "T1568",
  "T1571", "T1572", "T1573", "T1574", "T1578", "T1580",
];

const ALL_TECHNIQUES = [...PRIORITY_TECHNIQUES, ...SECONDARY_TECHNIQUES];

// ── Types ──────────────────────────────────────────────────────────────────────

interface AtomicEntry {
  technique: string;
  atomicName: string;
  description: string;
  command: string;
  platform: string;
}

// ── Phase 1: Write & execute Python fetch script ───────────────────────────────

function fetchAtomics(techniques: string[]): AtomicEntry[] {
  const pyScript = `
import sys
import json
import time
import urllib.request
import urllib.error

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

TECHNIQUES = ${JSON.stringify(techniques)}

def fill_placeholders(cmd, inputs):
    """Replace #{var} with default values from input_arguments."""
    if not cmd:
        return cmd
    result = str(cmd)
    for name, info in (inputs or {}).items():
        default = info.get('default', '') if isinstance(info, dict) else str(info)
        placeholder = '#{' + name + '}'
        # Use plausible literal if no default
        if not default:
            if 'path' in name.lower() or 'file' in name.lower():
                default = 'C:\\\\Windows\\\\Temp\\\\payload.exe'
            elif 'ip' in name.lower() or 'host' in name.lower():
                default = '192.168.1.100'
            elif 'user' in name.lower():
                default = 'Administrator'
            elif 'pass' in name.lower():
                default = 'P@ssw0rd123'
            elif 'url' in name.lower():
                default = 'http://example.com/payload'
            elif 'port' in name.lower():
                default = '4444'
            else:
                default = 'default_value'
        result = result.replace(placeholder, str(default))
    return result

def fetch_yaml(tid):
    url = f'https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/{tid}/{tid}.yaml'
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'ExSIEM-Test/1.0'})
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.read().decode('utf-8', errors='replace')
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None  # Not found, skip silently
            if attempt < 2:
                time.sleep(2)
        except Exception as e:
            if attempt < 2:
                time.sleep(2)
    return None

results = []

for tid in TECHNIQUES:
    raw = fetch_yaml(tid)
    if not raw:
        continue

    if not HAS_YAML:
        # Minimal fallback if pyyaml somehow unavailable
        results.append({
            'technique': tid,
            'atomicName': tid + ' atomic test',
            'description': 'YAML parsing unavailable',
            'command': 'no command available',
            'platform': 'unknown'
        })
        continue

    try:
        data = yaml.safe_load(raw)
    except Exception:
        continue

    if not isinstance(data, dict):
        continue

    atomic_tests = data.get('atomic_tests', [])
    if not isinstance(atomic_tests, list):
        continue

    for test in atomic_tests:
        if not isinstance(test, dict):
            continue

        name = str(test.get('name', 'Unknown Test'))
        desc = str(test.get('description', ''))
        inputs = test.get('input_arguments', {}) or {}
        executor = test.get('executor', {}) or {}

        # Determine platform
        platforms = test.get('supported_platforms', [])
        platform = ', '.join(platforms) if isinstance(platforms, list) else str(platforms)

        # Extract command (prefer 'command', fall back to 'steps')
        cmd = executor.get('command') or executor.get('steps') or ''
        if isinstance(cmd, list):
            cmd = '\\n'.join(str(c) for c in cmd)
        cmd = str(cmd)

        # Fill placeholders
        cmd = fill_placeholders(cmd, inputs)

        # Truncate very long commands
        if len(cmd) > 2000:
            cmd = cmd[:2000] + '...'

        results.append({
            'technique': tid,
            'atomicName': name,
            'description': desc[:500] if desc else '',
            'command': cmd,
            'platform': platform,
        })

print(json.dumps(results, ensure_ascii=False))
`;

  const pyFile = "/tmp/fetch-art.py";
  fs.writeFileSync(pyFile, pyScript, "utf8");

  console.log("Phase 1: Fetching Atomic Red Team YAMLs from GitHub...");
  console.log(`         Techniques to fetch: ${techniques.length}`);
  console.log("         (This may take 1-3 minutes with rate limiting)");
  console.log();

  let output: string;
  try {
    output = execSync(`python3 ${pyFile}`, {
      timeout: 300_000, // 5 minutes
      maxBuffer: 50 * 1024 * 1024,
      env: { ...process.env, DATABASE_URL: "postgresql://dummy" },
    }).toString("utf8");
  } catch (err: any) {
    console.error("Python fetch failed:", err.message);
    if (err.stdout) {
      output = err.stdout.toString("utf8");
    } else {
      return [];
    }
  }

  try {
    const parsed = JSON.parse(output.trim());
    return parsed as AtomicEntry[];
  } catch {
    console.error("Failed to parse Python output as JSON");
    console.error("Output (first 500 chars):", output.slice(0, 500));
    return [];
  }
}

// ── Phase 2: Evaluate rules against atomics ────────────────────────────────────

interface AtomicResult {
  atomic: AtomicEntry;
  firedRules: string[];
}

interface TechniqueResult {
  technique: string;
  techniqueName: string;
  atomicResults: AtomicResult[];
  coveredCount: number;
  uncoveredCount: number;
}

function evaluateAtomics(atomics: AtomicEntry[]): Map<string, TechniqueResult> {
  const byTechnique = new Map<string, TechniqueResult>();

  for (const atomic of atomics) {
    const { technique, atomicName, description, command } = atomic;

    // Build log object
    const logMessage = [technique, atomicName, description, command]
      .filter(Boolean)
      .join(" ");

    const log: Record<string, string> = {
      message: logMessage,
      source: "atomic-red-team",
      category: technique,
      raw: command,
    };

    // Evaluate all rules
    const firedRules: string[] = [];
    for (const rule of OUT_OF_BOX_RULES) {
      if (evalRule(log, rule)) {
        firedRules.push(rule.name);
      }
    }

    // Store result
    if (!byTechnique.has(technique)) {
      byTechnique.set(technique, {
        technique,
        techniqueName: TECHNIQUE_NAMES[technique] ?? technique,
        atomicResults: [],
        coveredCount: 0,
        uncoveredCount: 0,
      });
    }

    const techResult = byTechnique.get(technique)!;
    techResult.atomicResults.push({ atomic, firedRules });
    if (firedRules.length > 0) {
      techResult.coveredCount++;
    } else {
      techResult.uncoveredCount++;
    }
  }

  return byTechnique;
}

// ── Report formatter ───────────────────────────────────────────────────────────

function printReport(
  byTechnique: Map<string, TechniqueResult>,
  totalFetched: number,
  totalAtomics: number,
) {
  const SEP = "═".repeat(62);
  const DASH = "─".repeat(62);

  console.log(SEP);
  console.log("  RED CANARY ATOMIC RED TEAM vs ExSIEM RULES");
  console.log(SEP);
  console.log();
  console.log(
    `  Fetched ${totalFetched} techniques | ${totalAtomics} atomics total`,
  );
  console.log();

  // Print per-technique results
  let totalCovered = 0;
  let totalUncovered = 0;

  for (const [, result] of [...byTechnique.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
    const { technique, techniqueName, atomicResults } = result;
    const label = `── ${technique} – ${techniqueName} `;
    const padding = "─".repeat(Math.max(0, 62 - label.length));
    console.log(`${label}${padding}`);
    console.log();

    for (const { atomic, firedRules } of atomicResults) {
      const icon = firedRules.length > 0 ? "✅" : "⚠️ ";
      console.log(`  ${icon} [${atomic.atomicName}]`);
      if (firedRules.length > 0) {
        // Show up to 5 rules
        const displayed = firedRules.slice(0, 5);
        const extra = firedRules.length - displayed.length;
        const ruleList = displayed.join(", ") + (extra > 0 ? ` (+${extra} more)` : "");
        console.log(`       Rules fired: ${ruleList}`);
      } else {
        console.log(`       No rules fired — possible coverage gap`);
        if (atomic.command && atomic.command.length > 0) {
          const shortCmd = atomic.command.replace(/\s+/g, " ").slice(0, 120);
          console.log(`       Command hint: ${shortCmd}`);
        }
      }
    }

    totalCovered += result.coveredCount;
    totalUncovered += result.uncoveredCount;
    console.log();
  }

  // ── Summary ──────────────────────────────────────────────────────────────────
  console.log(SEP);
  console.log("  COVERAGE SUMMARY");
  console.log(SEP);
  console.log();

  const totalAtomicsTested = totalCovered + totalUncovered;
  const pct =
    totalAtomicsTested > 0
      ? ((totalCovered / totalAtomicsTested) * 100).toFixed(1)
      : "0.0";

  console.log(`  Techniques fetched:    ${totalFetched}`);
  console.log(`  Atomics tested:        ${totalAtomicsTested}`);
  console.log(`  Atomics with ≥1 rule:  ${totalCovered} (${pct}%)`);
  console.log(`  Atomics with 0 rules:  ${totalUncovered} — potential gaps`);
  console.log(`  Total SIEM rules:      ${OUT_OF_BOX_RULES.length}`);
  console.log();

  // Top uncovered techniques
  const uncoveredTechs = [...byTechnique.values()]
    .filter((t) => t.uncoveredCount > 0)
    .sort((a, b) => b.uncoveredCount - a.uncoveredCount)
    .slice(0, 20);

  if (uncoveredTechs.length > 0) {
    console.log("  TOP UNCOVERED TECHNIQUES (atomics with no rule matches):");
    for (const t of uncoveredTechs) {
      const total = t.coveredCount + t.uncoveredCount;
      console.log(
        `  - ${t.technique} (${t.techniqueName}) – ${t.uncoveredCount}/${total} atomics uncovered`,
      );
    }
    console.log();
  }

  // Best detected techniques
  const bestTechs = [...byTechnique.values()]
    .filter((t) => t.coveredCount > 0)
    .sort((a, b) => {
      const aTotal = a.coveredCount + a.uncoveredCount;
      const bTotal = b.coveredCount + b.uncoveredCount;
      const aPct = a.coveredCount / aTotal;
      const bPct = b.coveredCount / bTotal;
      if (bPct !== aPct) return bPct - aPct;
      return b.coveredCount - a.coveredCount;
    })
    .slice(0, 15);

  if (bestTechs.length > 0) {
    console.log("  BEST DETECTED TECHNIQUES:");
    for (const t of bestTechs) {
      const total = t.coveredCount + t.uncoveredCount;
      console.log(
        `  - ${t.technique} (${t.techniqueName}) – ${t.coveredCount}/${total} atomics detected`,
      );
    }
    console.log();
  }

  // Rules coverage — which rules fired most
  const ruleFireCount = new Map<string, number>();
  for (const result of byTechnique.values()) {
    for (const ar of result.atomicResults) {
      for (const r of ar.firedRules) {
        ruleFireCount.set(r, (ruleFireCount.get(r) ?? 0) + 1);
      }
    }
  }

  const topRules = [...ruleFireCount.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10);

  if (topRules.length > 0) {
    console.log("  MOST-FIRING RULES:");
    for (const [ruleName, count] of topRules) {
      console.log(`  - "${ruleName}" fired on ${count} atomics`);
    }
    console.log();
  }

  console.log(SEP);
}

// ── Fallback: synthetic log data for atomics when network fails ───────────────

function buildSyntheticAtomics(techniques: string[]): AtomicEntry[] {
  const SYNTH: Record<string, string[]> = {
    "T1003.001": ["lsass dump procdump", "mimikatz sekurlsa::logonpasswords", "rundll32 comsvcs.dll MiniDump"],
    "T1059.001": ["powershell -EncodedCommand", "powershell -ExecutionPolicy Bypass", "Invoke-Expression download"],
    "T1059.003": ["cmd.exe /c net user", "cmd /c whoami && ipconfig", "wscript.exe script.vbs"],
    "T1110":     ["failed login attempt", "invalid password authentication", "brute force login failure"],
    "T1486":     ["ransomware encrypt files", "vssadmin delete shadows", "cipher /w:C:\\"],
    "T1070.001": ["wevtutil cl Security", "Clear-EventLog", "auditpol /clear"],
  };

  const result: AtomicEntry[] = [];
  for (const tid of techniques) {
    const cmds = SYNTH[tid];
    if (!cmds) continue;
    for (const cmd of cmds) {
      result.push({
        technique: tid,
        atomicName: `Synthetic – ${cmd.slice(0, 40)}`,
        description: `Synthetic test for ${TECHNIQUE_NAMES[tid] ?? tid}`,
        command: cmd,
        platform: "windows",
      });
    }
  }
  return result;
}

// ── Main ───────────────────────────────────────────────────────────────────────

async function main() {
  console.log();
  console.log("═".repeat(62));
  console.log("  RED CANARY ATOMIC RED TEAM vs ExSIEM RULES");
  console.log(`  (${OUT_OF_BOX_RULES.length} rules loaded)`);
  console.log("═".repeat(62));
  console.log();

  // Phase 1 — fetch real ART data
  let atomics = fetchAtomics(ALL_TECHNIQUES);

  // If we got almost nothing, use synthetic fallback
  if (atomics.length < 5) {
    console.log(
      "Warning: Very few atomics fetched from GitHub. Using synthetic fallback data.",
    );
    atomics = buildSyntheticAtomics(ALL_TECHNIQUES);
  }

  const fetchedTechniques = new Set(atomics.map((a) => a.technique)).size;
  console.log(`Phase 1 complete: ${fetchedTechniques} techniques, ${atomics.length} atomics`);
  console.log();

  // Phase 2 — evaluate all rules
  console.log(`Phase 2: Evaluating ${OUT_OF_BOX_RULES.length} rules against ${atomics.length} atomics...`);
  console.log();

  const byTechnique = evaluateAtomics(atomics);

  // Print full report
  printReport(byTechnique, fetchedTechniques, atomics.length);
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
