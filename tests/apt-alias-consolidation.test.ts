// The library modelled the SAME threat actor under several names as SEPARATE
// rules, so one detection raised several identical criticals. Measured before
// the merge, against the real loaded library:
//
//   SUNBURST hit       → APT29 Cozy Bear TTP Cluster + APT29 Cozy Bear TTPs
//                        Detected + Midnight Blizzard   = 3 criticals
//                        …and those are three names for ONE group.
//   ShadowPad hit      → 3 APT41 rules  (4 criticals total)
//   Cobalt Strike hit  → 3 Cobalt Strike rules (5 criticals total)
//
// Event-level response dedup already collapses the automated RESPONSE, but the
// analyst still saw N identical criticals in the queue — which is the alert
// fatigue the whole rule effort is meant to reduce.
//
// The three survivors absorbed the union of their family's indicators. This test
// holds both halves of that claim: the duplicates are gone, AND every indicator
// the removed rules could match still matches. A merge that quietly dropped an
// IOC would be strictly worse than the duplication it fixed.
//
// Run: tsx --env-file=.env tests/apt-alias-consolidation.test.ts

import { ensureRulesLoaded, _fullScanMatchIds, _compiledRulesSnapshot } from "../server/realtimePipeline";
import { parseLogLine } from "../server/logParsers";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, name: string) {
  if (cond) { passed++; console.log(`  ✓ ${name}`); }
  else { failed++; fails.push(name); console.log(`  ✗ ${name}`); }
}

const TENANT = "default";

(async () => {
  if (!(await ensureRulesLoaded(60_000))) { console.error("rules failed to load"); process.exit(1); }
  const meta = new Map<string, { name: string; sev: string; thr: number }>();
  for (const r of _compiledRulesSnapshot() as any[]) {
    if ((r.tenantId || "") !== TENANT) continue;
    meta.set(r.id, { name: r.name, sev: r.severity ?? "?", thr: r.threshold ?? 1 });
  }

  /** Single-event rules that fire on a raw vendor line, walked through the real parser. */
  function firing(raw: string) {
    const p: any = parseLogLine(raw);
    const ev: any = {
      tenantId: TENANT, source: p?.source ?? "unknown", level: p?.level ?? "info",
      category: p?.category ?? "general", message: p?.message ?? "",
      sourceIp: p?.sourceIp, user: p?.user, action: p?.action,
      rawPayload: { raw }, timestamp: new Date(),
    };
    return [...(_fullScanMatchIds(ev) as Set<string>)]
      .map((id) => meta.get(id)).filter(Boolean)
      .filter((m) => m!.thr <= 1) as { name: string; sev: string; thr: number }[];
  }

  const edr = (detect: string) =>
    `<13>Aug  3 12:00:00 WIN01 CrowdStrike: DetectionSummaryEvent DetectName="${detect}" Severity=Critical ComputerName=FIN-WS-04`;

  // ── 1. No indicator was lost ────────────────────────────────────────────
  // Every literal the RETIRED rules could match must still raise its family's
  // surviving rule. These are the IOCs the merge folded in, one probe each.
  console.log("\n── every indicator from a retired rule still fires its family's rule ──");
  const COVERAGE: [string, string, string][] = [
    // [family survivor, indicator, why it was in the family]
    ["APT41 Activity Detected", "ShadowPad", "APT41 Activity Detected"],
    ["APT41 Activity Detected", "PlugX", "APT41 Dual-Use Tool Activity (retired)"],
    ["APT41 Activity Detected", "MessageTap", "APT41 Double Dragon - POISONPLUG (retired)"],
    ["APT41 Activity Detected", "POISONPLUG", "APT41 Double Dragon - POISONPLUG (retired)"],
    ["APT41 Activity Detected", "Winnti", "APT41 Dual-Use Tool Activity (retired)"],
    ["APT41 Activity Detected", "CROSSWALK", "APT41 Dual-Use Tool Activity (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "SUNBURST", "APT29 Cozy Bear TTPs Detected"],
    ["APT29 Cozy Bear TTPs Detected", "TEARDROP", "APT29 Cozy Bear TTPs Detected"],
    ["APT29 Cozy Bear TTPs Detected", "SUNSPOT", "APT29 Cozy Bear TTPs Detected"],
    ["APT29 Cozy Bear TTPs Detected", "RAINDROP", "Midnight Blizzard (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "EnvyScout", "APT29 Cozy Bear TTP Cluster (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "BEATDROP", "APT29 Cozy Bear TTP Cluster (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "BOOMBOX", "APT29 Cozy Bear TTP Cluster (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "NOBELIUM", "Midnight Blizzard (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "Midnight Blizzard", "Midnight Blizzard (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "avsvmcloud.com", "all three"],
    // Folded in when "Midnight Blizzard Russia-Nexus Credential Attack" (pack12)
    // was retired into this survivor in 2.1062.0 — it had shipped after the
    // consolidation above and put a SECOND critical on every SUNBURST hit
    // (B52-DET-001). These six are the indicators it carried that the survivor
    // did not already reach, so they are what the merge had to preserve.
    ["APT29 Cozy Bear TTPs Detected", "UNC2452", "Midnight Blizzard Russia-Nexus Credential Attack (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "Dark Halo", "Midnight Blizzard Russia-Nexus Credential Attack (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "MagicWeb", "Midnight Blizzard Russia-Nexus Credential Attack (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "FOGGYWEB", "Midnight Blizzard Russia-Nexus Credential Attack (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "GoldMax", "Midnight Blizzard Russia-Nexus Credential Attack (retired)"],
    ["APT29 Cozy Bear TTPs Detected", "GoldFinder", "Midnight Blizzard Russia-Nexus Credential Attack (retired)"],
    // Not the APT29 survivor any more, and deliberately so. 2.1312.0 took this
    // branch out of it after measuring what it actually matched: Entra's own
    // operation name `Add service principal credentials`, which is what an
    // administrator does every time they rotate a client secret. At CRITICAL,
    // naming a nation-state, on routine tenant administration.
    //
    // The indicator is still covered — that is what this table is for — just by
    // the rule that means it, at its own severity. Moving the row rather than
    // deleting it keeps the guarantee: no indicator a retired rule carried may
    // stop firing ANYTHING.
    ["Service Principal / App Registration Abuse", "add service principal credential", "behaviour leg, rehomed in 2.1312.0"],
    ["Cobalt Strike Beacon Indicator", "Cobalt Strike Beacon", "Cobalt Strike Beacon Detected (retired)"],
    ["Cobalt Strike Beacon Indicator", "cobaltstrike payload", "Cobalt Strike Beacon Activity (retired)"],
    ["Cobalt Strike Beacon Indicator", "artifact.exe", "Cobalt Strike Beacon Activity (retired)"],
    ["Cobalt Strike Beacon Indicator", "beacon.dll", "Cobalt Strike Beacon Activity (retired)"],
    ["Cobalt Strike Beacon Indicator", "malleable C2 profile", "Cobalt Strike Beacon Detected (retired)"],
    ["Cobalt Strike Beacon Indicator", "beacon sleep jitter", "Cobalt Strike Beacon Detected (retired)"],
    ["Cobalt Strike Beacon Indicator", "msf beacon", "Cobalt Strike Beacon Detected (retired)"],
  ];
  let lost = 0;
  for (const [survivor, indicator, origin] of COVERAGE) {
    const names = firing(edr(indicator)).map((f) => f.name);
    if (!names.includes(survivor)) { lost++; console.log(`  ✗ "${indicator}" no longer fires ${survivor}  [was in ${origin}]`); }
  }
  ok(lost === 0, `all ${COVERAGE.length} folded-in indicators still fire their family's rule (${lost} lost)`);

  // ── 2. The duplicates are actually gone ─────────────────────────────────
  console.log("\n── one detection raises ONE rule per actor, not one per alias ──");
  const familyCount = (raw: string, prefix: RegExp) =>
    firing(raw).filter((f) => prefix.test(f.name)).length;
  ok(familyCount(edr("ShadowPad"), /^APT41/) === 1,
    "a ShadowPad detection raises exactly one APT41 rule (was 3)");
  ok(familyCount(edr("SUNBURST"), /APT29|Midnight Blizzard|Cozy Bear/i) === 1,
    "a SUNBURST detection raises exactly one APT29/Cozy Bear/Midnight Blizzard rule (was 3 — all one group)");
  ok(familyCount(edr("Cobalt Strike Beacon"), /Cobalt Strike/i) === 1,
    "a Cobalt Strike detection raises exactly one Cobalt Strike rule (was 3)");

  // ── 3. The retired names are gone from the database, not just from source ──
  console.log("\n── retired rules are withdrawn from the store, not left running ──");
  const RETIRED = [
    "APT41 Dual-Use Tool Activity", "APT41 Double Dragon - POISONPLUG Malware",
    "APT29 Cozy Bear TTP Cluster", "Midnight Blizzard (Russian APT) Tactics",
    "Cobalt Strike Beacon Activity", "Cobalt Strike Beacon Detected",
    "Midnight Blizzard Russia-Nexus Credential Attack",
  ];
  const live = new Set([...meta.values()].map((m) => m.name));
  const stragglers = RETIRED.filter((n) => live.has(n));
  ok(stragglers.length === 0,
    `no retired rule is still loaded (${stragglers.join(", ") || "none"})`);

  // ── 4. Benign traffic is untouched by the widened patterns ──────────────
  // The survivors' patterns were WIDENED to absorb their families, so the merge
  // could only have added noise. It must not have.
  console.log("\n── the widened patterns stay off ordinary traffic ──");
  const BENIGN = [
    '<14>Aug  3 12:00:00 web01 nginx: 10.0.0.5 - - "GET /assets/app.min.js HTTP/1.1" 200 91234',
    "<38>Aug  3 12:00:00 app01 sshd[42]: Accepted publickey for deploy from 10.0.0.9 port 3312 ssh2",
    "<85>Aug  3 12:00:00 app01 sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
    "<14>Aug  3 12:00:00 mx01 postfix/smtp[9]: A1B2C: to=<bob@corp.example.com>, status=sent (250 OK)",
    "<30>Aug  3 12:00:00 dhcp01 dhcpd[812]: DHCPACK on 10.0.0.51 to 00:11:22:33:44:55 (laptop-7) via eth0",
  ];
  let noisy = 0;
  for (const b of BENIGN) {
    const hit = firing(b).filter((f) => /^APT41|APT29|Cozy Bear|Midnight Blizzard|Cobalt Strike/i.test(f.name));
    if (hit.length) { noisy++; console.log(`  ✗ ${hit.map((h) => h.name).join(", ")} fired on: ${b.slice(0, 80)}`); }
  }
  ok(noisy === 0, `no consolidated rule fires on ${BENIGN.length} ordinary log lines`);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  APT alias consolidation: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ One actor, one rule — and no indicator was lost folding them together");
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
