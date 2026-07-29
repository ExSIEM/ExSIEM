/**
 * Regression: Check Point Threat-Prevention severity must drive `level`.
 *
 * Check Point's IPS / Anti-Bot / Anti-Virus / Threat-Emulation blades emit an
 * explicit `severity` field (Log Exporter `splunk`/`generic` key=value format:
 * N/A|Informational|Low|Medium|High|Critical). In Detect mode the `action` is
 * "Detect"/"Inform" — NOT a drop/block keyword — so deriving `level` from the
 * action keyword alone silently leveled a Critical exploit attempt (e.g.
 * MS17-010 / EternalBlue) as `info`, sinking it below the `warn` floor that
 * threat-detection and alerting gates key on.
 *
 * The parser must take the WORST of (severity-derived level, action-derived
 * level) so a Critical/High detection is error/warn regardless of blade mode,
 * while plain firewall connection logs (no threat severity) keep their
 * action-derived level unchanged.
 *
 * Every line below is a real Check Point Log Exporter key=value record.
 *
 * Run:  npx tsx tests/checkpoint-severity.test.ts
 */

process.env.DATABASE_URL ||= "postgresql://test:test@localhost:5432/test";
process.env.SESSION_SECRET ||= "x".repeat(32);
process.env.FIELD_ENCRYPTION_KEY ||= "x".repeat(64);

interface Case {
  label: string;
  line: string;
  wantLevel: string;
  wantParser: string;
}

const CASES: Case[] = [
  {
    label: "IPS Detect mode, Critical (MS17-010) → error (was info)",
    line: "time=1692091800 action=Detect product=IPS severity=Critical attack=\"SMB Remote Code Execution\" protection_name=\"MS17-010\" src=185.220.100.240 dst=10.5.5.5 proto=6 s_port=39001 service=445 orig=192.168.1.1 rule_name=IPS-Detect",
    wantLevel: "error",
    wantParser: "checkpoint",
  },
  {
    label: "Anti-Bot Detect mode, High (C&C comms) → warn (was info)",
    line: "time=1692091800 action=Detect product=Anti-Bot severity=High malware_action=\"Communication with C&C\" src=10.0.0.55 dst=185.100.87.202 proto=6 service=443 orig=192.168.1.1 rule_name=AntiBot",
    wantLevel: "warn",
    wantParser: "checkpoint",
  },
  {
    label: "Anti-Virus Prevent mode, Medium → warn",
    line: "time=1692091800 action=Prevent product=Anti-Virus severity=Medium src=10.0.0.9 dst=45.1.2.3 proto=6 service=80 orig=192.168.1.1",
    wantLevel: "warn",
    wantParser: "checkpoint",
  },
  {
    label: "Numeric Check Point severity 4=Critical (Detect) → error (was info)",
    line: "time=1692091800 action=Detect product=Threat Emulation severity=4 src=203.0.113.7 dst=10.0.0.3 proto=6 service=25 orig=192.168.1.1",
    wantLevel: "error",
    wantParser: "checkpoint",
  },
  // ── Unchanged behaviour: plain firewall connection logs (no threat severity) ──
  {
    label: "Firewall accept, no severity → info (unchanged)",
    line: "time=1692091800 action=accept product=VPN-1 & FireWall-1 src=10.0.0.9 dst=8.8.8.8 proto=17 service=53 orig=192.168.1.1 rule=5",
    wantLevel: "info",
    wantParser: "checkpoint",
  },
  {
    label: "Firewall drop, no severity → warn (unchanged, action-driven)",
    line: "time=1692091800 action=drop product=VPN-1 & FireWall-1 src=203.0.113.9 dst=10.0.0.9 proto=6 service=23 orig=192.168.1.1 rule=22",
    wantLevel: "warn",
    wantParser: "checkpoint",
  },
  {
    label: "Firewall accept, severity=Informational → info (unchanged)",
    line: "time=1692091800 action=accept product=VPN-1 & FireWall-1 severity=Informational src=10.0.0.9 dst=8.8.8.8 proto=17 service=53 orig=192.168.1.1",
    wantLevel: "info",
    wantParser: "checkpoint",
  },
];

async function main(): Promise<void> {
  const { parseLogLine } = await import("../server/logParsers");
  let passed = 0;
  const failures: string[] = [];

  for (const c of CASES) {
    const r: any = parseLogLine(c.line) || {};
    const problems: string[] = [];
    if (String(r.parserUsed || "") !== c.wantParser) {
      problems.push(`parser=${r.parserUsed} expected ${c.wantParser}`);
    }
    if (String(r.level || "") !== c.wantLevel) {
      problems.push(`level=${r.level} expected ${c.wantLevel}`);
    }
    if (problems.length) failures.push(`[${c.label}] ${problems.join(", ")}`);
    else passed++;
  }

  console.log(`checkpoint-severity: ${passed}/${CASES.length} assertions passed`);
  if (failures.length) {
    console.error("\nFAILURES:");
    for (const f of failures) console.error("  " + f);
    process.exit(1);
  }
  console.log("PASS");
}

main().catch((e) => { console.error(e); process.exit(1); });
