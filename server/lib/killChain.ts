/**
 * Shared MITRE ATT&CK kill-chain helpers.
 *
 * Canonical form everywhere here is the tactic ID ("TA0001"); display names
 * and kill-chain ordering live in TACTIC_META. Events carry either structured
 * technique IDs (alerts.mitreTechniqueIds) or loose category vocabularies
 * (alerts.category enum, securityLogs.category, uebaAnomalies.anomalyCategory),
 * so both derivation paths are provided.
 *
 * #StumpIndustriesLLC;)
 */

import { MITRE_TACTICS } from "../mitreAttackLibrary";
import { foldLogCategory } from "@shared/logCategory";

export interface TacticMeta {
  id: string;    // "TA0001"
  name: string;  // "Initial Access"
  order: number; // 1..14 kill-chain position
}

// Full kill chain in attack order
export const TACTIC_META: TacticMeta[] = [
  { id: "TA0043", name: "Reconnaissance", order: 1 },
  { id: "TA0042", name: "Resource Development", order: 2 },
  { id: "TA0001", name: "Initial Access", order: 3 },
  { id: "TA0002", name: "Execution", order: 4 },
  { id: "TA0003", name: "Persistence", order: 5 },
  { id: "TA0004", name: "Privilege Escalation", order: 6 },
  { id: "TA0005", name: "Defense Evasion", order: 7 },
  { id: "TA0006", name: "Credential Access", order: 8 },
  { id: "TA0007", name: "Discovery", order: 9 },
  { id: "TA0008", name: "Lateral Movement", order: 10 },
  { id: "TA0009", name: "Collection", order: 11 },
  { id: "TA0011", name: "Command and Control", order: 12 },
  { id: "TA0010", name: "Exfiltration", order: 13 },
  { id: "TA0040", name: "Impact", order: 14 },
];

const TACTIC_BY_ID = new Map(TACTIC_META.map(t => [t.id, t]));

export function tacticMeta(id: string): TacticMeta | undefined {
  return TACTIC_BY_ID.get(id);
}

// Technique ID → tactic ID, built once from the ATT&CK library
const TECHNIQUE_TO_TACTIC: Record<string, string> = (() => {
  const m: Record<string, string> = {};
  for (const tactic of MITRE_TACTICS) {
    for (const tech of tactic.techniques) {
      m[tech.id] = tactic.id;
      const base = tech.id.split(".")[0];
      if (!m[base]) m[base] = tactic.id;
    }
  }
  return m;
})();

// Loose category vocabularies (alert enum, log categories, UEBA anomaly
// categories) → tactic ID
const CATEGORY_TO_TACTIC_ID: Record<string, string> = {
  // alerts.category enum
  reconnaissance: "TA0043",
  intrusion: "TA0001",
  phishing: "TA0001",
  malware: "TA0002",
  data_exfil: "TA0010",
  dos: "TA0040",
  // securityLogs.category vocabulary
  authentication: "TA0006",
  credential_access: "TA0006",
  execution: "TA0002",
  persistence: "TA0003",
  lateral_movement: "TA0008",
  exfiltration: "TA0010",
  defense_evasion: "TA0005",
  privilege_escalation: "TA0004",
  discovery: "TA0007",
  collection: "TA0009",
  command_and_control: "TA0011",
  c2: "TA0011",
  initial_access: "TA0001",
  impact: "TA0040",
  // agent detection categories (endpoint collectors; hyphens normalize to _)
  process: "TA0002",
  cryptominer: "TA0040",
  kernel: "TA0005",
  device: "TA0001",
  network: "TA0011",
  dns: "TA0011",
  firewall: "TA0005",
  container: "TA0002",
  identity: "TA0006",
  // UEBA anomaly categories
  access: "TA0001",
  data: "TA0009",
  privilege: "TA0004",
};

/** Tactic ID for a technique ID ("T1110" or "T1566.001"), or null. */
export function tacticForTechnique(techniqueId: string | null | undefined): string | null {
  if (!techniqueId) return null;
  // Uppercase: TECHNIQUE_TO_TACTIC keys come from the uppercase library, but callers may
  // pass a user/AI-supplied lowercase id. Mirror the coverage modules' normalization.
  const id = String(techniqueId).toUpperCase();
  return TECHNIQUE_TO_TACTIC[id] ?? TECHNIQUE_TO_TACTIC[id.split(".")[0]] ?? null;
}

/** Distinct tactic IDs represented by a list of technique IDs. */
export function tacticsForTechniques(techniqueIds: (string | null | undefined)[] | null | undefined): string[] {
  const out = new Set<string>();
  for (const t of techniqueIds || []) {
    const tacticId = tacticForTechnique(t);
    if (tacticId) out.add(tacticId);
  }
  return [...out];
}

/** Tactic ID for a loose category string, or null if unmapped. */
export function tacticForCategory(raw: string | null | undefined): string | null {
  if (!raw) return null;
  if (TACTIC_BY_ID.has(raw)) return raw; // already a tactic ID
  const key = foldLogCategory(raw);
  return CATEGORY_TO_TACTIC_ID[key] ?? null;
}
