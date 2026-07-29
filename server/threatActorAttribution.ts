/**
 * ExSIEM Threat Actor Attribution Engine
 *
 * Matches observed MITRE ATT&CK technique IDs against a curated database of
 * known threat actors (APT groups, ransomware gangs, FIN groups).
 * Returns ranked matches with confidence scores.
 *
 * #StumpIndustriesLLC;)
 */

// ── Threat Actor Database ────────────────────────────────────────────────────

export interface ThreatActor {
  id: string;              // e.g. "APT28"
  name: string;            // e.g. "Fancy Bear"
  aliases: string[];       // e.g. ["Sofacy", "STRONTIUM", "Pawn Storm"]
  origin: string;          // e.g. "Russia"
  originFlag: string;      // ISO 3166-1 alpha-2 country code for UI flag display
  motivation: string;      // e.g. "espionage"
  targetSectors: string[]; // e.g. ["government", "defense", "energy"]
  mitreTechniqueIds: string[]; // e.g. ["T1078", "T1566", "T1059"]
  description: string;
  riskLevel: "critical" | "high" | "medium";
}

export interface ThreatActorMatch {
  actor: ThreatActor;
  score: number;           // 0-100
  matchingTechniques: string[];
  confidence: "high" | "medium" | "low";
  // True when this match is one of several near-tied candidates (e.g. multiple
  // RaaS actors sharing the same TTPs), so the confidence was capped and the
  // analyst should treat the set as candidates, not a single attribution.
  ambiguous?: boolean;
}

export const THREAT_ACTOR_DATABASE: ThreatActor[] = [
  // ── Russian APTs ──────────────────────────────────────────────────────────
  {
    id: "APT28",
    name: "Fancy Bear",
    aliases: ["Sofacy", "STRONTIUM", "Pawn Storm", "Sednit", "Tsar Team", "Iron Twilight"],
    origin: "Russia",
    originFlag: "RU",
    motivation: "espionage",
    targetSectors: ["government", "defense", "military", "political_parties", "energy", "aerospace"],
    mitreTechniqueIds: [
      "T1059.001", "T1059.003", "T1078", "T1566.001", "T1566.002",
      "T1203", "T1190", "T1133", "T1071.001", "T1041",
      "T1105", "T1027", "T1036", "T1112", "T1218.011",
      "T1547.001", "T1053.005", "T1021.001", "T1021.002", "T1057",
    ],
    description: "Russian GRU-linked APT known for targeting political organizations, government entities, and military institutions worldwide. Responsible for high-profile operations including DNC breach and French election interference.",
    riskLevel: "critical",
  },
  {
    id: "APT29",
    name: "Cozy Bear",
    aliases: ["The Dukes", "CozyDuke", "Office Monkeys", "MiniDuke", "YTTRIUM", "Midnight Blizzard", "Nobelium"],
    origin: "Russia",
    originFlag: "RU",
    motivation: "espionage",
    targetSectors: ["government", "think_tanks", "healthcare", "technology", "NGOs"],
    mitreTechniqueIds: [
      "T1566.001", "T1566.002", "T1204.002", "T1190", "T1078",
      "T1021.001", "T1021.002", "T1021.006", "T1071.001", "T1041",
      "T1105", "T1027", "T1027.002", "T1140", "T1553.002",
      "T1574.001", "T1547.001", "T1053.005", "T1003.001", "T1558.003",
    ],
    description: "Russian SVR-linked group responsible for SolarWinds supply chain attack (SUNBURST), Microsoft breach, and numerous cyber-espionage campaigns targeting government and NGO networks globally.",
    riskLevel: "critical",
  },
  {
    id: "Sandworm",
    name: "Sandworm",
    aliases: ["Voodoo Bear", "TeleBots", "Quedagh", "Black Energy", "Iridium", "Seashell Blizzard"],
    origin: "Russia",
    originFlag: "RU",
    motivation: "sabotage",
    targetSectors: ["energy", "industrial_control_systems", "government", "media", "transportation"],
    mitreTechniqueIds: [
      "T1190", "T1133", "T1078", "T1059.001", "T1059.003",
      "T1486", "T1561.002", "T1485", "T1078.003", "T1105",
      "T1071.001", "T1027", "T1036", "T1055", "T1112",
      "T1489", "T1490", "T1529", "T1543.003", "T1547.001",
    ],
    description: "Russian GRU Unit 74455 responsible for NotPetya, Ukraine power grid attacks, and Olympic Destroyer. Specializes in destructive attacks on critical infrastructure.",
    riskLevel: "critical",
  },
  {
    id: "Turla",
    name: "Turla",
    aliases: ["Waterbug", "VENOMOUS BEAR", "Krypton", "Snake", "Uroburos", "Secret Blizzard"],
    origin: "Russia",
    originFlag: "RU",
    motivation: "espionage",
    targetSectors: ["government", "defense", "military", "embassies", "research"],
    mitreTechniqueIds: [
      "T1190", "T1078", "T1566.001", "T1203", "T1059.001",
      "T1071.001", "T1071.004", "T1041", "T1027", "T1055.001",
      "T1574.001", "T1574.002", "T1547.001", "T1053.005", "T1021.002",
      "T1105", "T1036.005", "T1070.004", "T1003.001", "T1119",
    ],
    description: "Russian FSB-linked group conducting long-running espionage campaigns. Known for sophisticated rootkits, hijacking satellite internet connections, and targeting military/government worldwide since the 1990s.",
    riskLevel: "critical",
  },

  // ── Chinese APTs ──────────────────────────────────────────────────────────
  {
    id: "APT1",
    name: "Comment Crew",
    aliases: ["Comment Panda", "TG-8223", "BrownFox", "Shanghai Group"],
    origin: "China",
    originFlag: "CN",
    motivation: "espionage",
    targetSectors: ["aerospace", "defense", "technology", "telecoms", "media", "energy"],
    mitreTechniqueIds: [
      "T1566.001", "T1204.002", "T1059.001", "T1059.003", "T1078",
      "T1021.002", "T1021.001", "T1071.001", "T1041", "T1105",
      "T1027", "T1036", "T1112", "T1547.001", "T1053.005",
      "T1003.001", "T1057", "T1083", "T1119", "T1039",
    ],
    description: "PLA Unit 61398 conducting large-scale IP theft targeting US and Western critical sectors. Mandiant's APT1 report (2013) exposed extensive multi-year intrusion campaigns.",
    riskLevel: "high",
  },
  {
    id: "APT10",
    name: "Stone Panda",
    aliases: ["MenuPass", "Cloud Hopper", "Red Apollo", "POTASSIUM", "Cicada"],
    origin: "China",
    originFlag: "CN",
    motivation: "espionage",
    targetSectors: ["managed_service_providers", "healthcare", "government", "aviation", "maritime"],
    mitreTechniqueIds: [
      "T1190", "T1133", "T1078", "T1566.001", "T1059.001",
      "T1071.001", "T1041", "T1105", "T1027", "T1036",
      "T1547.001", "T1053.005", "T1021.001", "T1021.002", "T1003.001",
      "T1083", "T1119", "T1039", "T1070.004", "T1560.001",
    ],
    description: "Chinese MSS-linked group conducting Operation Cloud Hopper, targeting MSPs to gain access to client networks. Known for hijacking supply chains to exfiltrate intellectual property globally.",
    riskLevel: "high",
  },
  {
    id: "APT41",
    name: "Double Dragon",
    aliases: ["Winnti", "Barium", "Bronze Atlas", "Wicked Panda", "Brass Typhoon"],
    origin: "China",
    originFlag: "CN",
    motivation: "espionage_and_financial",
    targetSectors: ["gaming", "healthcare", "technology", "telecoms", "government", "pharmaceutical"],
    mitreTechniqueIds: [
      "T1190", "T1133", "T1078", "T1566.001", "T1566.002",
      "T1059.001", "T1059.003", "T1071.001", "T1041", "T1105",
      "T1027", "T1036", "T1055", "T1112", "T1547.001",
      "T1053.005", "T1021.001", "T1021.002", "T1003.001", "T1486",
    ],
    description: "Dual-mission Chinese APT conducting both state-sponsored espionage and financially motivated cybercrime. Compromised video game companies for financial gain while also supporting Chinese intelligence objectives.",
    riskLevel: "critical",
  },

  // ── North Korean APTs ─────────────────────────────────────────────────────
  {
    id: "Lazarus",
    name: "Lazarus Group",
    aliases: ["HIDDEN COBRA", "Guardians of Peace", "ZINC", "Whois Hacking Team", "Diamond Sleet"],
    origin: "North Korea",
    originFlag: "KP",
    motivation: "financial_and_espionage",
    targetSectors: ["financial", "cryptocurrency", "defense", "aerospace", "media"],
    mitreTechniqueIds: [
      "T1566.001", "T1566.002", "T1204.002", "T1059.001", "T1059.003",
      "T1078", "T1190", "T1071.001", "T1041", "T1105",
      "T1027", "T1036", "T1055", "T1486", "T1485",
      "T1547.001", "T1053.005", "T1021.001", "T1003.001", "T1560.001",
    ],
    description: "DPRK Bureau 121 unit responsible for Sony Pictures hack, SWIFT banking heists, WannaCry ransomware, and cryptocurrency theft totaling billions. Primarily motivated by sanction evasion and revenue generation for DPRK.",
    riskLevel: "critical",
  },
  {
    id: "Kimsuky",
    name: "Kimsuky",
    aliases: ["Velvet Chollima", "Black Banshee", "Thallium", "Emerald Sleet", "APT43"],
    origin: "North Korea",
    originFlag: "KP",
    motivation: "espionage",
    targetSectors: ["government", "think_tanks", "academic", "defense", "nuclear"],
    mitreTechniqueIds: [
      "T1566.001", "T1566.002", "T1204.001", "T1204.002", "T1078",
      "T1071.001", "T1071.003", "T1041", "T1105", "T1027",
      "T1036", "T1547.001", "T1053.005", "T1003.001", "T1057",
      "T1083", "T1119", "T1113", "T1115", "T1056.001",
    ],
    description: "North Korean APT focused on intelligence gathering about Korean peninsula policy, nuclear topics, and sanctions. Uses spear-phishing and watering hole attacks to compromise think tanks and government officials.",
    riskLevel: "high",
  },

  // ── FIN Groups ────────────────────────────────────────────────────────────
  {
    id: "TA505",
    name: "TA505",
    aliases: ["Hive0065", "Cl0p Ransomware Group"],
    origin: "Eastern Europe",
    originFlag: "UA",
    motivation: "financial",
    targetSectors: ["financial", "healthcare", "retail", "manufacturing"],
    mitreTechniqueIds: [
      "T1566.001", "T1204.002", "T1059.001", "T1059.003", "T1027",
      "T1036", "T1055", "T1071.001", "T1041", "T1486",
      "T1489", "T1490", "T1485", "T1078", "T1133",
      "T1105", "T1547.001", "T1053.005", "T1021.002", "T1560.001",
    ],
    description: "Financially motivated threat group operating Cl0p ransomware and large-scale phishing campaigns distributing FlawedAmmyy, SDBbot, and other malware. Known for massive MOVEit and GoAnywhere file transfer exploits.",
    riskLevel: "high",
  },
  {
    id: "FIN7",
    name: "FIN7",
    aliases: ["Carbanak Group", "Navigator Group", "ITG14", "Carbon Spider"],
    origin: "Russia/Ukraine",
    originFlag: "UA",
    motivation: "financial",
    targetSectors: ["restaurant", "hospitality", "retail", "financial", "healthcare"],
    mitreTechniqueIds: [
      "T1566.001", "T1566.002", "T1204.002", "T1059.001", "T1059.007",
      "T1078", "T1071.001", "T1041", "T1105", "T1027",
      "T1036", "T1055", "T1547.001", "T1053.005", "T1021.001",
      "T1021.002", "T1003.001", "T1083", "T1119", "T1560.001",
    ],
    description: "Sophisticated eCrime group targeting point-of-sale systems in hospitality and retail sectors, stealing payment card data. Known for Carbanak backdoor and meticulous reconnaissance before attacks.",
    riskLevel: "high",
  },
  {
    id: "FIN8",
    name: "FIN8",
    aliases: ["Syssphinx"],
    origin: "Unknown",
    originFlag: "XX",
    motivation: "financial",
    targetSectors: ["retail", "hospitality", "entertainment", "healthcare"],
    mitreTechniqueIds: [
      "T1078", "T1566.001", "T1204.002", "T1059.001", "T1059.003",
      "T1071.001", "T1041", "T1105", "T1027", "T1036",
      "T1055", "T1547.001", "T1053.005", "T1021.001", "T1021.002",
      "T1003.001", "T1083", "T1119", "T1486", "T1489",
    ],
    description: "Financially motivated group specializing in POS malware deployment across retail and hospitality networks. Known for long periods of inactivity between campaigns followed by targeted intrusions using BADHATCH and Sardonic malware.",
    riskLevel: "high",
  },
  {
    id: "Carbanak",
    name: "Carbanak",
    aliases: ["Anunak", "FIN7 precursor"],
    origin: "Eastern Europe",
    originFlag: "UA",
    motivation: "financial",
    targetSectors: ["banking", "financial", "retail"],
    mitreTechniqueIds: [
      "T1566.001", "T1204.002", "T1059.001", "T1078", "T1021.001",
      "T1021.002", "T1071.001", "T1041", "T1105", "T1027",
      "T1036", "T1055", "T1547.001", "T1003.001", "T1057",
      "T1083", "T1119", "T1113", "T1056.001", "T1560.001",
    ],
    description: "Pioneer of large-scale bank heists using advanced malware to monitor and mimic bank employee behavior. Stole over $1 billion from financial institutions across 30+ countries by manipulating interbank transfer systems.",
    riskLevel: "critical",
  },

  // ── Ransomware Groups ─────────────────────────────────────────────────────
  {
    id: "DarkSide",
    name: "DarkSide",
    aliases: ["Carbon Spider affiliate", "BlackMatter precursor"],
    origin: "Russia",
    originFlag: "RU",
    motivation: "financial",
    targetSectors: ["energy", "manufacturing", "financial", "healthcare"],
    mitreTechniqueIds: [
      "T1190", "T1133", "T1078", "T1566.001", "T1059.001",
      "T1059.003", "T1021.001", "T1021.002", "T1071.001", "T1041",
      "T1105", "T1027", "T1486", "T1489", "T1490",
      "T1485", "T1003.001", "T1560.001", "T1547.001", "T1057",
    ],
    description: "Ransomware-as-a-Service operator responsible for Colonial Pipeline attack causing fuel shortages across US East Coast in 2021. Claimed to avoid critical infrastructure but disrupted major energy supply chain.",
    riskLevel: "critical",
  },
  {
    id: "REvil",
    name: "REvil / Sodinokibi",
    aliases: ["GOLD SOUTHFIELD", "Pinchy Spider", "Sodinokibi"],
    origin: "Russia",
    originFlag: "RU",
    motivation: "financial",
    targetSectors: ["technology", "manufacturing", "legal", "food_agriculture", "healthcare"],
    mitreTechniqueIds: [
      "T1190", "T1133", "T1078", "T1566.001", "T1059.001",
      "T1059.003", "T1021.001", "T1021.002", "T1071.001", "T1041",
      "T1105", "T1027", "T1486", "T1489", "T1490",
      "T1485", "T1003.001", "T1560.001", "T1547.001", "T1112",
    ],
    description: "Prolific RaaS group behind Kaseya VSA supply chain attack affecting 1500+ businesses, JBS meat processor attack, and the $70M ransomware demand. Operated until Russian FSB arrests in early 2022.",
    riskLevel: "critical",
  },
  {
    id: "Conti",
    name: "Conti",
    aliases: ["Wizard Spider", "Gold Ulrick"],
    origin: "Russia",
    originFlag: "RU",
    motivation: "financial",
    targetSectors: ["healthcare", "government", "manufacturing", "education", "financial"],
    mitreTechniqueIds: [
      "T1190", "T1133", "T1078", "T1566.001", "T1566.002",
      "T1059.001", "T1059.003", "T1021.001", "T1021.002", "T1071.001",
      "T1041", "T1105", "T1027", "T1486", "T1489",
      "T1490", "T1485", "T1003.001", "T1560.001", "T1547.001",
    ],
    description: "One of the most prolific RaaS operations with over 400 attacks on critical infrastructure including Irish HSE healthcare system. Conti leaks (2022) exposed detailed internal operations before the group disbanded.",
    riskLevel: "critical",
  },
  {
    id: "LockBit",
    name: "LockBit",
    aliases: ["ABCD ransomware", "LockBit 2.0", "LockBit 3.0 / Black", "LockBit Green"],
    origin: "Russia",
    originFlag: "RU",
    motivation: "financial",
    targetSectors: ["manufacturing", "professional_services", "financial", "healthcare", "government"],
    mitreTechniqueIds: [
      "T1190", "T1133", "T1078", "T1566.001", "T1059.001",
      "T1059.003", "T1021.001", "T1021.002", "T1071.001", "T1041",
      "T1105", "T1027", "T1486", "T1489", "T1490",
      "T1485", "T1003.001", "T1560.001", "T1547.001", "T1574.001",
    ],
    description: "World's most prolific ransomware group with thousands of victims globally. Notable for automated attack capabilities, triple extortion (encrypt + steal + DDoS), and built-in security researcher bug bounty program.",
    riskLevel: "critical",
  },
  {
    id: "Cl0p",
    name: "Cl0p",
    aliases: ["TA505", "FIN11 affiliate", "Lace Tempest"],
    origin: "Russia/Ukraine",
    originFlag: "UA",
    motivation: "financial",
    targetSectors: ["technology", "healthcare", "financial", "manufacturing", "government"],
    mitreTechniqueIds: [
      "T1190", "T1133", "T1078", "T1059.001", "T1059.003",
      "T1021.001", "T1021.002", "T1071.001", "T1041", "T1105",
      "T1027", "T1036", "T1486", "T1489", "T1490",
      "T1485", "T1003.001", "T1560.001", "T1547.001", "T1083",
    ],
    description: "Ransomware/extortion group specializing in mass exploitation of zero-day vulnerabilities in file transfer software (MOVEit, GoAnywhere, Accellion FTA), affecting thousands of organizations simultaneously.",
    riskLevel: "critical",
  },
  {
    id: "BlackCat",
    name: "BlackCat / ALPHV",
    aliases: ["ALPHV", "Noberus", "Scattered Spider affiliate"],
    origin: "Russia",
    originFlag: "RU",
    motivation: "financial",
    targetSectors: ["healthcare", "financial", "manufacturing", "technology", "government"],
    mitreTechniqueIds: [
      "T1190", "T1133", "T1078", "T1566.001", "T1059.001",
      "T1059.003", "T1021.001", "T1021.002", "T1071.001", "T1041",
      "T1105", "T1027", "T1486", "T1489", "T1490",
      "T1485", "T1003.001", "T1560.001", "T1547.001", "T1574.002",
    ],
    description: "First major ransomware written in Rust, enabling cross-platform attacks. Responsible for Change Healthcare attack causing months-long US pharmacy outages. Used advanced intermittent encryption to evade detection.",
    riskLevel: "critical",
  },
  {
    id: "ScatteredSpider",
    name: "Scattered Spider",
    aliases: ["UNC3944", "Muddled Libra", "Octo Tempest", "Star Fraud", "Roasted 0ktapus"],
    origin: "USA/UK",
    originFlag: "US",
    motivation: "financial",
    targetSectors: ["telecoms", "gaming", "hospitality", "financial", "technology"],
    mitreTechniqueIds: [
      "T1078", "T1566.001", "T1566.004", "T1621", "T1111",
      "T1059.001", "T1059.003", "T1021.001", "T1021.007", "T1071.001",
      "T1041", "T1105", "T1027", "T1486", "T1489",
      "T1490", "T1003.001", "T1560.001", "T1213.003", "T1530",
    ],
    description: "English-speaking threat group (primarily US/UK teenagers) using social engineering and SIM swapping to bypass MFA. Breached MGM Resorts, Caesars Entertainment, and Okta using help-desk vishing attacks.",
    riskLevel: "critical",
  },
];

// ── Technique Rarity Scoring ─────────────────────────────────────────────────
// Techniques used by fewer actors are rarer and more diagnostic

function buildTechniqueRarityMap(): Map<string, number> {
  const counts = new Map<string, number>();
  for (const actor of THREAT_ACTOR_DATABASE) {
    for (const tid of actor.mitreTechniqueIds) {
      counts.set(tid, (counts.get(tid) ?? 0) + 1);
    }
  }
  return counts;
}

const TECHNIQUE_RARITY: Map<string, number> = buildTechniqueRarityMap();
const TOTAL_ACTORS = THREAT_ACTOR_DATABASE.length;

/**
 * Inverse-document-frequency weight for a technique:
 * Techniques used by few actors score higher than ubiquitous ones.
 */
function techniqueWeight(tid: string): number {
  const count = TECHNIQUE_RARITY.get(tid) ?? 1;
  return Math.log(TOTAL_ACTORS / count) + 1; // IDF-like, always >= 1
}

// ── Attribution Function ──────────────────────────────────────────────────────

/**
 * Given a list of MITRE ATT&CK technique IDs observed in an incident,
 * returns the top matching threat actors ranked by weighted overlap score.
 *
 * @param mitreTechniqueIds - observed technique IDs (e.g. ["T1059.001", "T1078"])
 * @param topN              - maximum results to return (default 5)
 */
export function attributeThreatActors(
  mitreTechniqueIds: string[],
  topN = 5,
): ThreatActorMatch[] {
  if (!mitreTechniqueIds || mitreTechniqueIds.length === 0) return [];

  const observed = new Set(mitreTechniqueIds.map((t) => t.trim().toUpperCase()));
  // Parent (base) technique of every observed id, so a sub-technique satisfies its
  // parent. `baseOf("T1059.001") === "T1059"`, `baseOf("T1059") === "T1059"`.
  const baseOf = (t: string) => t.split(".")[0];
  const observedBases = new Set(Array.from(observed).map(baseOf));

  const results: ThreatActorMatch[] = [];

  for (const actor of THREAT_ACTOR_DATABASE) {
    const actorTechniques = new Set(actor.mitreTechniqueIds.map((t) => t.toUpperCase()));

    const matching: string[] = [];
    let weightedMatchScore = 0;
    let totalActorWeight = 0;

    for (const tid of actorTechniques) {
      const w = techniqueWeight(tid);
      totalActorWeight += w;
      // Match ACROSS the parent/sub-technique boundary, not only exact ids:
      //  - exact:                 actor T1059.001 vs observed T1059.001
      //  - actor SUB, obs PARENT: actor T1059.001 satisfied by observed T1059
      //  - actor PARENT, obs SUB: actor T1059 satisfied by observed T1059.001
      // Sibling sub-techniques (T1059.001 vs T1059.003) do NOT match — they are
      // distinct behaviors. Previously only the exact case matched, so an actor's
      // parent TTP and a detector's sub-technique (or vice versa) silently missed,
      // undercounting attribution overlap. (Threat-intel follow-up.)
      const base = baseOf(tid);
      const isMatch = observed.has(tid) || observed.has(base) || observedBases.has(tid);
      if (isMatch) {
        matching.push(tid);
        weightedMatchScore += w;
      }
    }

    if (matching.length === 0) continue;

    // Score = weighted overlap / total actor technique weight, scaled 0-100
    const rawScore = totalActorWeight > 0 ? (weightedMatchScore / totalActorWeight) * 100 : 0;
    // Bonus for matching many techniques in absolute terms (avoids over-weighting actors with few TTPs)
    const coverageBonus = Math.min(10, matching.length * 0.5);
    const score = Math.min(100, rawScore + coverageBonus);

    const matchRatio = matching.length / actorTechniques.size;
    const confidence: "high" | "medium" | "low" =
      matchRatio >= 0.4 ? "high" : matchRatio >= 0.2 ? "medium" : "low";

    results.push({ actor, score, matchingTechniques: matching, confidence });
  }

  // Sort by score descending
  results.sort((a, b) => b.score - a.score);

  // Ambiguity guard: several RaaS actors (DarkSide/REvil/Conti/LockBit/Cl0p/BlackCat/…)
  // share ~19 of 20 techniques, so a generic ransomware TTP set scores many of them
  // into the "high" band and the top pick is an essentially arbitrary leader of a
  // crowded field — presenting N simultaneous "high-confidence" attributions to
  // DIFFERENT actors misdirects the investigation. Keep "high" ONLY for a single
  // clearly-dominant leader (its score exceeds the runner-up by >= SEPARATION_MARGIN);
  // otherwise demote the whole high cluster to "medium" and mark it ambiguous so the
  // analyst treats the set as candidates. A distinctive TTP set that truly points at
  // one actor still yields a lone dominant "high".
  const SEPARATION_MARGIN = 10;
  const highs = results.filter(r => r.confidence === "high");
  if (highs.length >= 2) {
    const clearLeader = (highs[0].score - highs[1].score) >= SEPARATION_MARGIN;
    for (let i = 0; i < highs.length; i++) {
      if (i === 0 && clearLeader) continue; // sole dominant leader keeps "high"
      highs[i].confidence = "medium";
      highs[i].ambiguous = true;
    }
  }

  return results.slice(0, topN);
}

/**
 * Get a single threat actor by ID.
 */
export function getThreatActorById(id: string): ThreatActor | undefined {
  return THREAT_ACTOR_DATABASE.find((a) => a.id.toUpperCase() === id.toUpperCase());
}

/**
 * Get all threat actors.
 */
export function getAllThreatActors(): ThreatActor[] {
  return THREAT_ACTOR_DATABASE;
}
