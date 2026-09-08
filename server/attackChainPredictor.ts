// INTEGRATION REQUIRED - Add to server/index.ts:
// import { startAttackChainAnalyzer } from "./attackChainPredictor";
// startAttackChainAnalyzer();
//
// Add routes to server/routes.ts:
// import { getActiveChains } from "./attackChainPredictor";
// GET /api/attack-chains → getActiveChains(req.user.tenantId)
// GET /api/attack-chains/:id → get specific chain
// POST /api/attack-chains/analyze → trigger manual analysis

import { sql, and, eq, desc, gte, inArray } from "drizzle-orm";
import {
  pgTable, text, varchar, timestamp, jsonb, integer, real, index, boolean,
} from "drizzle-orm/pg-core";
import { db } from "./db";
import { alerts, securityLogs, tenants } from "@shared/schema";
import { randomUUID } from "crypto";
import { createChildLogger } from "./logger";
import { isPrivateOrReservedIp } from "./ipScope";

const log = createChildLogger("attack-chain-predictor");

// ── Schema ────────────────────────────────────────────────────────────────────

export const attackChains = pgTable("attack_chains", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  chainName: text("chain_name").notNull(),
  status: text("status", { enum: ["active", "resolved", "monitoring"] }).notNull().default("active"),
  confidence: real("confidence").notNull().default(0),
  observedTactics: jsonb("observed_tactics").notNull().default([]),
  observedTechniques: jsonb("observed_techniques").notNull().default([]),
  predictedNextTactics: jsonb("predicted_next_tactics").notNull().default([]),
  sourceIps: jsonb("source_ips").notNull().default([]),
  targetAssets: jsonb("target_assets").notNull().default([]),
  firstObservedAt: timestamp("first_observed_at").defaultNow(),
  lastActivityAt: timestamp("last_activity_at").defaultNow(),
  resolvedAt: timestamp("resolved_at"),
  alertIds: jsonb("alert_ids").notNull().default([]),
  offenseId: varchar("offense_id"),
  attackerProfile: text("attacker_profile", {
    enum: ["nation_state", "organized_crime", "hacktivism", "insider", "opportunistic", "unknown"],
  }).notNull().default("unknown"),
  killChainProgress: integer("kill_chain_progress").notNull().default(0),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_attack_chains_tenant").on(table.tenantId),
  index("idx_attack_chains_status").on(table.status),
  index("idx_attack_chains_last_activity").on(table.lastActivityAt),
]);

// ── Types ─────────────────────────────────────────────────────────────────────

export type AttackChain = typeof attackChains.$inferSelect;

export interface ObservedTechnique {
  tacticId: string;
  techniqueId: string;
  techniqueName: string;
  firstSeen: string;
  lastSeen: string;
  evidence: string[];
}

export interface PredictedMove {
  tacticId: string;
  tacticName: string;
  probability: number;
  reasoning: string;
  defenseRecommendations: string[];
}

// ── MITRE ATT&CK Kill Chain ───────────────────────────────────────────────────

const TACTIC_ORDER: { id: string; name: string; order: number }[] = [
  { id: "TA0043", name: "Reconnaissance",       order: 1  },
  { id: "TA0042", name: "Resource Development",  order: 2  },
  { id: "TA0001", name: "Initial Access",        order: 3  },
  { id: "TA0002", name: "Execution",             order: 4  },
  { id: "TA0003", name: "Persistence",           order: 5  },
  { id: "TA0004", name: "Privilege Escalation",  order: 6  },
  { id: "TA0005", name: "Defense Evasion",       order: 7  },
  { id: "TA0006", name: "Credential Access",     order: 8  },
  { id: "TA0007", name: "Discovery",             order: 9  },
  { id: "TA0008", name: "Lateral Movement",      order: 10 },
  { id: "TA0009", name: "Collection",            order: 11 },
  { id: "TA0011", name: "Command and Control",   order: 12 },
  { id: "TA0010", name: "Exfiltration",          order: 13 },
  { id: "TA0040", name: "Impact",                order: 14 },
];

const TACTIC_MAP = new Map(TACTIC_ORDER.map((t) => [t.id, t]));
const TACTIC_ORDER_MAP = new Map(TACTIC_ORDER.map((t) => [t.id, t.order]));

// Defense recommendations per tactic
const TACTIC_DEFENSES: Record<string, string[]> = {
  TA0043: ["Enable network flow logging", "Block external enumeration scans", "Reduce public OSINT exposure"],
  TA0042: ["Monitor certificate transparency logs", "Track newly registered domains", "Alert on infrastructure similar to yours"],
  TA0001: ["Enforce MFA on all external-facing services", "Patch CVEs within 48h SLA", "Deploy WAF rules"],
  TA0002: ["Restrict PowerShell execution policy", "Enable Script Block Logging", "Whitelist allowed executables"],
  TA0003: ["Audit scheduled tasks and startup entries", "Monitor registry run keys", "Alert on new services"],
  TA0004: ["Monitor privilege escalation events (4672, 4673)", "Restrict local admin accounts", "Enable UAC auditing"],
  TA0005: ["Alert on log clearing events (1102, 104)", "Monitor for timestomping", "Deploy AMSI"],
  TA0006: ["Enable Credential Guard", "Disable NTLM where possible", "Monitor LSASS access"],
  TA0007: ["Restrict WMI and Remote Registry", "Alert on bulk AD queries", "Honeypot accounts"],
  TA0008: ["Restrict lateral movement protocols (SMB, WMI, RDP)", "Implement micro-segmentation", "Alert on pass-the-hash"],
  TA0009: ["Monitor bulk file access", "Alert on archive creation", "Restrict staging directories"],
  TA0011: ["Block known C2 infrastructure", "Monitor unusual outbound ports", "Deploy DNS sinkholing"],
  TA0010: ["DLP on email and cloud uploads", "Alert on large outbound transfers", "Block unauthorized cloud storage"],
  TA0040: ["Offline backups tested and isolated", "Disable administrative shares", "Monitor for disk wipe tools"],
};

// Category-to-tactic mapping for alert classification
const CATEGORY_TACTIC_MAP: Record<string, string[]> = {
  reconnaissance:    ["TA0043"],
  // Phishing is Initial Access (T1566/TA0001). TA0042 is Resource Development —
  // attacker-side infra prep a victim SIEM never observes. Mapping it here
  // fabricated a "Resource Development" kill-chain phase and spuriously set
  // hasRecon=true (feeding the nation_state heuristic). Match the sibling
  // causalityEngine/killChain maps, which use Initial Access only.
  phishing:         ["TA0001"],
  intrusion:        ["TA0001", "TA0002"],
  malware:          ["TA0002", "TA0003", "TA0005"],
  dos:              ["TA0040"],
  data_exfil:       ["TA0010", "TA0009"],
  policy_violation: ["TA0005", "TA0007"],
  other:            ["TA0002"],
};

// MITRE technique-to-tactic mapping (sample mapping for well-known techniques)
const TECHNIQUE_TACTIC_MAP: Record<string, string> = {
  "T1595": "TA0043", "T1592": "TA0043", "T1589": "TA0043",
  "T1583": "TA0042", "T1584": "TA0042",
  "T1190": "TA0001", "T1566": "TA0001", "T1078": "TA0001",
  "T1059": "TA0002", "T1204": "TA0002", "T1053": "TA0002",
  "T1547": "TA0003", "T1543": "TA0003", "T1197": "TA0003",
  "T1548": "TA0004", "T1134": "TA0004", "T1055": "TA0004",
  "T1070": "TA0005", "T1036": "TA0005", "T1027": "TA0005",
  "T1003": "TA0006", "T1110": "TA0006", "T1555": "TA0006",
  "T1082": "TA0007", "T1083": "TA0007", "T1069": "TA0007",
  "T1021": "TA0008", "T1570": "TA0008", "T1534": "TA0008",
  "T1005": "TA0009", "T1074": "TA0009", "T1560": "TA0009",
  "T1071": "TA0011", "T1095": "TA0011", "T1572": "TA0011",
  "T1041": "TA0010", "T1048": "TA0010", "T1567": "TA0010",
  "T1485": "TA0040", "T1486": "TA0040", "T1491": "TA0040",
};

// Chain name generator
const CHAIN_ADJECTIVES = ["Alpha", "Beta", "Gamma", "Delta", "Epsilon", "Zeta", "Theta", "Sigma", "Omega", "Lambda"];
const CHAIN_NOUNS = ["Campaign", "Operation", "Incident", "Intrusion", "Activity"];
let chainCounter = 100;

function generateChainName(): string {
  const n = chainCounter++;
  const adj = CHAIN_ADJECTIVES[n % CHAIN_ADJECTIVES.length];
  const noun = CHAIN_NOUNS[(n + 2) % CHAIN_NOUNS.length];
  return `APT ${noun} ${adj}-${n}`;
}

// ── Core Logic ────────────────────────────────────────────────────────────────

export function mapAlertToTactics(alert: any): string[] {
  const tactics = new Set<string>();

  // From MITRE technique IDs
  if (alert.mitreTechniqueIds && Array.isArray(alert.mitreTechniqueIds)) {
    for (const tech of alert.mitreTechniqueIds) {
      // Normalize case: TECHNIQUE_TACTIC_MAP keys are uppercase (T1190), but a user/AI-
      // supplied rule can store a lowercase id (correlation-rule create keeps them
      // verbatim). Without this, "t1190" missed the map and contributed no tactic — and
      // at the observed-technique path below fell through to the TA0002 default, MIS-
      // LABELING an Initial-Access technique as Execution. Mirror the coverage modules.
      const baseId = tech.split(".")[0].toUpperCase();
      if (TECHNIQUE_TACTIC_MAP[baseId]) {
        tactics.add(TECHNIQUE_TACTIC_MAP[baseId]);
      }
    }
  }

  // From category
  if (alert.category && CATEGORY_TACTIC_MAP[alert.category]) {
    for (const t of CATEGORY_TACTIC_MAP[alert.category]) {
      tactics.add(t);
    }
  }

  return [...tactics];
}

export function predictNextMoves(chain: AttackChain): PredictedMove[] {
  const observed = (chain.observedTactics as string[]) ?? [];
  if (observed.length === 0) return [];

  // Find the highest kill chain position observed
  let maxOrder = 0;
  for (const tacticId of observed) {
    const order = TACTIC_ORDER_MAP.get(tacticId) ?? 0;
    if (order > maxOrder) maxOrder = order;
  }

  const predictions: PredictedMove[] = [];
  const observedSet = new Set(observed);

  // Predict the next tactics not yet seen, up to 2 kill-chain steps ahead
  // (distance 1 = direct successor, distance 2 = one skip). The distance>=3
  // break below bounds this to at most 2 predictions by design — attribution
  // beyond two phases is too speculative to action.
  for (const tactic of TACTIC_ORDER) {
    if (observedSet.has(tactic.id)) continue;

    const distance = tactic.order - maxOrder;
    if (distance <= 0) continue;

    let probability: number;
    let reasoning: string;

    if (distance === 1) {
      // Base 75% for direct successor; +5% if multiple tactics were observed (active campaign)
      probability = 75 + Math.min(15, observed.length * 3);
      // Name the tactic the successor is computed FROM (the kill-chain-furthest
      // one, maxOrder) — observed[last] is insertion order and could name a
      // different, earlier tactic in the analyst-facing reasoning.
      const furthest = observed.find((t) => (TACTIC_ORDER_MAP.get(t) ?? 0) === maxOrder);
      reasoning = `Directly follows ${TACTIC_MAP.get(furthest ?? "")?.name ?? "observed tactic"} in the kill chain. High likelihood based on observed progression.`;
    } else if (distance === 2) {
      // Base 45% for two steps out; +3% per additional observed tactic
      probability = 45 + Math.min(10, observed.length * 2);
      reasoning = `Two steps ahead in the kill chain. Attackers may skip intermediate phases or execute rapidly.`;
    } else {
      break; // Only predict up to 2 steps ahead
    }

    predictions.push({
      tacticId: tactic.id,
      tacticName: tactic.name,
      probability,
      reasoning,
      defenseRecommendations: TACTIC_DEFENSES[tactic.id] ?? [],
    });
  }

  return predictions;
}

/** RFC1918 / loopback / link-local — an "internal" source for insider heuristics.
 *  One definition, in ipScope.ts: this copy missed CGNAT, 0.0.0.0 and the
 *  reserved ranges, so those read as external here and internal elsewhere. */
function isInternalIp(ip?: string): boolean {
  if (!ip || ip === "unknown") return false;
  return isPrivateOrReservedIp(ip);
}

function inferAttackerProfile(
  observedTactics: string[],
  alertCount: number,
  internalSingleSource: boolean,
): AttackChain["attackerProfile"] {
  const tacticSet = new Set(observedTactics);
  const hasRecon = tacticSet.has("TA0043") || tacticSet.has("TA0042");
  const hasExfil = tacticSet.has("TA0010");
  const hasLateral = tacticSet.has("TA0008");
  const hasImpact = tacticSet.has("TA0040");
  const tacticCount = observedTactics.length;

  if (tacticCount >= 6 && hasExfil && hasLateral && hasRecon) return "nation_state";
  if (tacticCount >= 4 && hasExfil) return "organized_crime";
  if (hasImpact && !hasExfil) return "hacktivism";
  // Insider = concentrated activity from a single INTERNAL source. Groups are
  // built per single source IP, so the old `uniqueIpCount === 1` test was
  // degenerate (always true for a new chain) and labeled any external scanner
  // with >10 alerts as an "insider". Require the source to be internal.
  if (internalSingleSource && alertCount > 10) return "insider";
  if (tacticCount <= 2) return "opportunistic";
  return "unknown";
}

export function calculateConfidence(
  alertCount: number,
  uniqueIps: number,
  tacticCount: number,
  timeSpanHours: number,
): number {
  let conf = 0;

  // Evidence count (up to 40 points)
  conf += Math.min(40, alertCount * 5);

  // Distinct evidence sources — multiple IPs correlating = lower confidence per source, but broader picture
  conf += Math.min(20, uniqueIps <= 3 ? uniqueIps * 5 : 15);

  // Tactic breadth (up to 25 points)
  conf += Math.min(25, tacticCount * 6);

  // Time clustering — tight window = higher confidence
  if (timeSpanHours <= 1) conf += 15;
  else if (timeSpanHours <= 6) conf += 10;
  else if (timeSpanHours <= 24) conf += 5;

  return Math.min(100, Math.round(conf));
}

export function calculateKillChainProgress(observedTactics: string[]): number {
  if (observedTactics.length === 0) return 0;
  const maxOrder = Math.max(...observedTactics.map((t) => TACTIC_ORDER_MAP.get(t) ?? 0));
  return Math.round((maxOrder / 14) * 100);
}

// ── Alert Grouping ────────────────────────────────────────────────────────────

interface AlertGroup {
  sourceIp: string;
  alerts: any[];
  tactics: Set<string>;
  techniques: Map<string, { name: string; firstSeen: Date; lastSeen: Date; evidence: string[] }>;
  targetAssets: Set<string>;
  alertIds: string[];
}

async function fetchRecentAlerts(tenantId: string): Promise<any[]> {
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  try {
    return await db
      .select()
      .from(alerts)
      .where(
        and(
          eq(alerts.tenantId, tenantId),
          gte(alerts.createdAt, since),
        )
      )
      .orderBy(desc(alerts.createdAt))
      .limit(500);
  } catch {
    return [];
  }
}

function groupAlertsBySourceIpAndTime(alertList: any[]): AlertGroup[] {
  const groups = new Map<string, AlertGroup>();

  for (const alert of alertList) {
    // Attempt to extract source IP from IOCs, metadata, or description. The
    // iocs.ips/sourceIps/source_ips shapes exist only in test fixtures and demo
    // data — no production alert writer emits them (deceptionEngine writes the
    // singular iocs.sourceIp; realtimePipeline and the report routes use the
    // metadata->>'sourceIp' convention; BLADE/SOAR/agent alerts set no iocs at
    // all). Reading only those shapes made every real alert fall through to
    // "unknown" and be skipped, leaving the whole kill-chain prediction feature
    // inert outside seeded data. Fall back through the real shapes, ending with
    // the description regex causalityEngine already uses.
    const iocs = alert.iocs as any;
    let sourceIp = "unknown";

    if (iocs && typeof iocs === "object") {
      const ips = iocs.ips ?? iocs.sourceIps ?? iocs.source_ips ?? [];
      if (Array.isArray(ips) && ips.length > 0 && ips[0]) sourceIp = String(ips[0]);
      else if (typeof iocs.sourceIp === "string" && iocs.sourceIp) sourceIp = iocs.sourceIp;
    }
    if (sourceIp === "unknown") {
      const md = alert.metadata as any;
      if (md && typeof md === "object" && typeof md.sourceIp === "string" && md.sourceIp) {
        sourceIp = md.sourceIp;
      }
    }
    if (sourceIp === "unknown") {
      const m = (alert.description || "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      if (m) sourceIp = m[0];
    }

    // "unknown" is the absence-of-IP sentinel, not a correlating entity —
    // grouping on it fuses every IP-less alert in the same tenant+hour into
    // one fabricated attack chain (merged tactics, inflated kill-chain
    // progress). Skip these, matching causalityEngine's NON_ENTITY_VALUES
    // contract and the "unknown" special-case already used when emitting
    // sourceIps below.
    if (sourceIp === "unknown") continue;

    // Build a grouping key: sourceIp + rough time bucket (1h)
    const hour = new Date(alert.createdAt).toISOString().slice(0, 13);
    const key = `${sourceIp}::${hour}`;

    if (!groups.has(key)) {
      groups.set(key, {
        sourceIp,
        alerts: [],
        tactics: new Set(),
        techniques: new Map(),
        targetAssets: new Set(),
        alertIds: [],
      });
    }

    const group = groups.get(key)!;
    group.alerts.push(alert);
    group.alertIds.push(alert.id);

    // Map tactics
    for (const tacticId of mapAlertToTactics(alert)) {
      group.tactics.add(tacticId);
    }

    // Map techniques
    if (alert.mitreTechniqueIds && Array.isArray(alert.mitreTechniqueIds)) {
      for (const techId of alert.mitreTechniqueIds) {
        // Uppercase so the group key + the TECHNIQUE_TACTIC_MAP lookup below match the
        // uppercase catalog (a lowercase id would otherwise be mislabeled TA0002).
        const baseId = techId.split(".")[0].toUpperCase();
        const createdAt = new Date(alert.createdAt);
        if (!group.techniques.has(baseId)) {
          group.techniques.set(baseId, {
            name: techId,
            firstSeen: createdAt,
            lastSeen: createdAt,
            evidence: [],
          });
        } else {
          const existing = group.techniques.get(baseId)!;
          if (createdAt < existing.firstSeen) existing.firstSeen = createdAt;
          if (createdAt > existing.lastSeen) existing.lastSeen = createdAt;
        }
        const tech = group.techniques.get(baseId)!;
        tech.evidence.push(alert.id);
      }
    }

    // Target assets from title/description
    if (alert.title) {
      const ipMatch = alert.title.match(/\b(\d{1,3}\.){3}\d{1,3}\b/g);
      if (ipMatch) {
        for (const ip of ipMatch) {
          if (ip !== sourceIp) group.targetAssets.add(ip);
        }
      }
    }
  }

  // Only return groups with at least 2 alerts (reduces noise)
  return [...groups.values()].filter((g) => g.alerts.length >= 2);
}

// ── Main Analysis Function ────────────────────────────────────────────────────

export async function analyzeAttackChains(tenantId: string): Promise<void> {
  try {
    const recentAlerts = await fetchRecentAlerts(tenantId);
    if (recentAlerts.length === 0) return;

    const groups = groupAlertsBySourceIpAndTime(recentAlerts);

    for (const group of groups) {
      const observedTactics = [...group.tactics];
      if (observedTactics.length === 0) continue;

      // Build observed techniques array
      const observedTechniques: ObservedTechnique[] = [];
      for (const [techId, info] of group.techniques) {
        const tacticId = TECHNIQUE_TACTIC_MAP[techId] ?? "TA0002";
        observedTechniques.push({
          tacticId,
          techniqueId: techId,
          techniqueName: info.name,
          firstSeen: info.firstSeen.toISOString(),
          lastSeen: info.lastSeen.toISOString(),
          evidence: info.evidence.slice(0, 10),
        });
      }

      // Single-pass min/max instead of Math.min/max(...arr) spread —
      // an incident-storm attack chain can absolutely accumulate enough
      // alerts to hit the V8 spread stack limit (~100 k).
      let alertMinMs = Infinity, alertMaxMs = -Infinity;
      for (const a of group.alerts) {
        const ms = new Date(a.createdAt).getTime();
        if (ms < alertMinMs) alertMinMs = ms;
        if (ms > alertMaxMs) alertMaxMs = ms;
      }
      const timeSpanHours = group.alerts.length > 1
        ? (alertMaxMs - alertMinMs) / (1000 * 60 * 60)
        : 0;

      const confidence = calculateConfidence(
        group.alerts.length,
        1, // one source IP per group by construction ("unknown" groups are skipped above)
        observedTactics.length,
        timeSpanHours,
      );

      const killChainProgress = calculateKillChainProgress(observedTactics);
      const attackerProfile = inferAttackerProfile(observedTactics, group.alerts.length, isInternalIp(group.sourceIp));

      // Find the active chain that already contains any of these alert IDs.
      //
      // This used to `.limit(50)` the tenant's active chains with NO ORDER BY and
      // then scan them in JS. Two failures, both silent:
      //
      //  - A tenant with more than 50 active chains could simply not have the
      //    matching chain in the fetched page, so `existing` came back undefined
      //    and a DUPLICATE chain was created for an intrusion already being
      //    tracked. It degrades exactly when it matters — a busy environment is
      //    the one with many open chains.
      //  - With no ORDER BY, *which* 50 rows come back is planner- and
      //    heap-order-dependent, so the same input could merge correctly on one
      //    cycle and fork a duplicate on the next.
      //
      // Done in SQL instead: overlap is tested against every active chain, and
      // the most recently active match wins deterministically when more than one
      // chain shares an alert. (An array can't bind to `= ANY($1)` through
      // Drizzle, hence the json_array_elements_text form used elsewhere here.)
      // find-or-create is a check-then-act: SELECT the active chain that shares an
      // alert, then UPDATE it or INSERT a new one. Reachable from BOTH the 5-minute
      // scheduler AND POST /api/attack-chains/analyze (requireAnalyst), so two
      // concurrent triggers for the same tenant race — both find no existing chain
      // and both INSERT, forking a duplicate chain for one intrusion (a real,
      // deterministically-reproducible fork); when a chain exists both read the same
      // row and both UPDATE, a lost update. Serialize per correlating entity with a
      // transaction + xact advisory lock keyed on (tenant, sourceIp) — the same key
      // every concurrent caller derives for this group — exactly as the sibling
      // causalityEngine guards its chain-path find-or-create. Different sourceIps
      // (independent groups) still proceed in parallel.
      await db.transaction(async (tx: typeof db) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${(tenantId || "") + ":chain:" + group.sourceIp}))`);

      const [existing] = await tx
        .select()
        .from(attackChains)
        .where(and(
          eq(attackChains.tenantId, tenantId),
          eq(attackChains.status, "active"),
          sql`EXISTS (
            SELECT 1
            FROM jsonb_array_elements_text(${attackChains.alertIds}) AS chain_alert(id)
            WHERE chain_alert.id IN (
              SELECT value FROM json_array_elements_text(${JSON.stringify(group.alertIds)}::json)
            )
          )`,
        ))
        .orderBy(desc(attackChains.lastActivityAt), attackChains.id)
        .limit(1);

      // Build a fake chain object for prediction
      const tempChain = {
        observedTactics: JSON.stringify(observedTactics),
      } as any;
      tempChain.observedTactics = observedTactics;

      const predictions = predictNextMoves({ ...tempChain });

      const targetAssets = [...group.targetAssets];
      const sourceIps = group.sourceIp !== "unknown" ? [group.sourceIp] : [];

      if (existing) {
        // Merge and update existing chain
        const mergedTactics = [...new Set([...(existing.observedTactics as string[]), ...observedTactics])];
        // Newest MAX_CHAIN_ALERT_IDS only: the union was unbounded, and a
        // persistent scanner added up to 500 ids a day to a jsonb array that
        // is rewritten every 5-minute cycle and unnested by every other group's
        // find-existing query. Ids beyond the 24 h alert window are never
        // needed for matching (fetchRecentAlerts bounds the candidates).
        const mergedAlertIds = [...new Set([...(existing.alertIds as string[]), ...group.alertIds])].slice(-MAX_CHAIN_ALERT_IDS);
        const mergedSourceIps = [...new Set([...(existing.sourceIps as string[]), ...sourceIps])];
        const mergedTargets = [...new Set([...(existing.targetAssets as string[]), ...targetAssets])];

        // Union-merge the technique evidence by techniqueId (min firstSeen / max
        // lastSeen). The old code REPLACED the chain's accumulated techniques with
        // only this group's, erasing the forensic timeline every 5-min cycle as
        // earlier-tactic alerts aged out of the 24h window.
        const techById = new Map<string, ObservedTechnique>();
        for (const t of ((existing.observedTechniques as ObservedTechnique[]) ?? [])) techById.set(t.techniqueId, t);
        for (const t of observedTechniques) {
          const prev = techById.get(t.techniqueId);
          if (!prev) { techById.set(t.techniqueId, t); continue; }
          techById.set(t.techniqueId, {
            ...prev,
            firstSeen: prev.firstSeen < t.firstSeen ? prev.firstSeen : t.firstSeen,
            lastSeen: prev.lastSeen > t.lastSeen ? prev.lastSeen : t.lastSeen,
            evidence: [...new Set([...(prev.evidence ?? []), ...(t.evidence ?? [])])].slice(0, 10),
          });
        }
        const mergedTechniques = [...techById.values()];

        const newKillChainProgress = calculateKillChainProgress(mergedTactics);
        const newAttackerProfile = inferAttackerProfile(mergedTactics, mergedAlertIds.length, mergedSourceIps.length === 1 && isInternalIp(mergedSourceIps[0]));
        // Compute the time-clustering span from the MERGED technique timeline, not
        // this cycle's group.alerts. timeSpanHours covers only the current 5-min
        // group, so a chain that has really been active for ~20h got the tight
        // "<=1h" +15 confidence bonus whenever a small recent burst merged in,
        // instead of the "<=24h" +5 tier its accumulated span warrants.
        let mtMin = Infinity, mtMax = -Infinity;
        for (const t of mergedTechniques) {
          const fs = new Date(t.firstSeen).getTime();
          const ls = new Date(t.lastSeen).getTime();
          if (Number.isFinite(fs) && fs < mtMin) mtMin = fs;
          if (Number.isFinite(ls) && ls > mtMax) mtMax = ls;
        }
        const mergedSpanHours = (Number.isFinite(mtMin) && Number.isFinite(mtMax) && mtMax > mtMin)
          ? (mtMax - mtMin) / (1000 * 60 * 60)
          : timeSpanHours;
        const newConfidence = calculateConfidence(mergedAlertIds.length, mergedSourceIps.length, mergedTactics.length, mergedSpanHours);
        // Predict from the MERGED tactic set, not the pre-merge group's tactics —
        // otherwise a chain already at Exfiltration regresses its predictions to an
        // earlier stage when a new group of earlier-tactic alerts merges in.
        const mergedPredictions = predictNextMoves({ observedTactics: mergedTactics } as any);

        const updatedChain: AttackChain = {
          ...existing,
          observedTactics: mergedTactics,
          observedTechniques: mergedTechniques,
          predictedNextTactics: mergedPredictions,
          sourceIps: mergedSourceIps,
          targetAssets: mergedTargets,
          alertIds: mergedAlertIds,
          confidence: newConfidence,
          killChainProgress: newKillChainProgress,
          attackerProfile: newAttackerProfile,
          lastActivityAt: new Date(),
          updatedAt: new Date(),
        };

        await tx
          .update(attackChains)
          .set({
            observedTactics: mergedTactics,
            observedTechniques: mergedTechniques,
            predictedNextTactics: mergedPredictions,
            sourceIps: mergedSourceIps,
            targetAssets: mergedTargets,
            alertIds: mergedAlertIds,
            confidence: newConfidence,
            killChainProgress: newKillChainProgress,
            attackerProfile: newAttackerProfile,
            lastActivityAt: new Date(),
            updatedAt: new Date(),
          })
          .where(eq(attackChains.id, existing.id));
      } else {
        // Create new chain
        await tx.insert(attackChains).values({
          id: randomUUID(),
          tenantId,
          chainName: generateChainName(),
          status: "active",
          confidence,
          observedTactics,
          observedTechniques,
          predictedNextTactics: predictions,
          sourceIps,
          targetAssets,
          alertIds: group.alertIds,
          attackerProfile,
          killChainProgress,
          firstObservedAt: new Date(alertMinMs === Infinity ? Date.now() : alertMinMs),
          lastActivityAt: new Date(alertMaxMs === -Infinity ? Date.now() : alertMaxMs),
          createdAt: new Date(),
          updatedAt: new Date(),
        });
      }
      });
    }

    log.info(`[attack-chain] Analysis complete for tenant ${tenantId}: ${groups.length} groups processed`);
  } catch (err) {
    log.error(`[attack-chain] Analysis failed for tenant ${tenantId}: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
  }
}

export async function getActiveChains(tenantId: string): Promise<AttackChain[]> {
  try {
    return await db
      .select()
      .from(attackChains)
      .where(
        and(
          eq(attackChains.tenantId, tenantId),
          inArray(attackChains.status, ["active", "monitoring"]),
        )
      )
      .orderBy(desc(attackChains.lastActivityAt))
      .limit(100);
  } catch {
    return [];
  }
}

export async function getChainById(tenantId: string, chainId: string): Promise<AttackChain | null> {
  try {
    const rows = await db
      .select()
      .from(attackChains)
      .where(and(eq(attackChains.id, chainId), eq(attackChains.tenantId, tenantId)))
      .limit(1);
    return rows[0] ?? null;
  } catch {
    return null;
  }
}

/**
 * Estate-wide chain counters, counted in SQL.
 *
 * The Attack Chains page folded its four headline cards over the response of
 * getAllChainsForTenant(), which caps at 200 ordered by lastActivityAt DESC.
 * "Active Chains" therefore counted only the active chains among the 200 most
 * recently touched — a tenant past that cap silently lost the rest — and
 * "Avg Kill Chain Progress" / "Predicted Next Actions" averaged and summed over
 * that same arbitrary window. Counting here keeps the labels honest.
 *
 * predicted_next_tactics is jsonb; jsonb_array_length is only defined for
 * arrays, so guard on the type rather than letting a malformed row abort the
 * whole aggregate.
 */
export interface AttackChainStats {
  total: number;
  active: number;
  monitoring: number;
  resolved: number;
  critical: number;
  avgProgress: number;
  totalPredictions: number;
}

export async function getChainStatsForTenant(tenantId: string): Promise<AttackChainStats> {
  const empty: AttackChainStats = {
    total: 0, active: 0, monitoring: 0, resolved: 0, critical: 0, avgProgress: 0, totalPredictions: 0,
  };
  try {
    const result: any = await db.execute(sql`
      SELECT
        COUNT(*)::int                                                              AS total,
        COUNT(*) FILTER (WHERE status = 'active')::int                             AS active,
        COUNT(*) FILTER (WHERE status = 'monitoring')::int                         AS monitoring,
        COUNT(*) FILTER (WHERE status = 'resolved')::int                           AS resolved,
        COUNT(*) FILTER (WHERE status = 'active' AND kill_chain_progress >= 50)::int AS critical,
        COALESCE(ROUND(AVG(kill_chain_progress) FILTER (WHERE status = 'active')), 0)::int AS avg_progress,
        COALESCE(SUM(
          CASE WHEN status = 'active' AND jsonb_typeof(predicted_next_tactics) = 'array'
               THEN jsonb_array_length(predicted_next_tactics) ELSE 0 END
        ), 0)::int                                                                 AS total_predictions
      FROM attack_chains
      WHERE tenant_id = ${tenantId}
    `);
    const r = ((result as any).rows ?? result)[0] ?? {};
    return {
      total: Number(r.total) || 0,
      active: Number(r.active) || 0,
      monitoring: Number(r.monitoring) || 0,
      resolved: Number(r.resolved) || 0,
      critical: Number(r.critical) || 0,
      avgProgress: Number(r.avg_progress) || 0,
      totalPredictions: Number(r.total_predictions) || 0,
    };
  } catch {
    return empty;
  }
}

export async function getAllChainsForTenant(tenantId: string): Promise<AttackChain[]> {
  try {
    return await db
      .select()
      .from(attackChains)
      .where(eq(attackChains.tenantId, tenantId))
      .orderBy(desc(attackChains.lastActivityAt))
      .limit(200);
  } catch {
    return [];
  }
}

// ── Background Scheduler ──────────────────────────────────────────────────────

const ANALYSIS_INTERVAL_MS = 5 * 60 * 1000; // 5 minutes
/** An active chain with no new alert for this long is auto-resolved. */
const CHAIN_INACTIVITY_DAYS = 14;
/** Upper bound on alert ids retained per chain (newest kept). */
const MAX_CHAIN_ALERT_IDS = 2000;
let analyzerTimer: NodeJS.Timeout | null = null;
// Guards the self-reschedule against a leader demotion landing mid-cycle: the timer
// has already fired (so stop()'s clearTimeout is a no-op) and the running cycle would
// otherwise re-arm a fresh timer AFTER stop ran, leaving a demoted ex-leader writing
// shared attack_chains forever alongside the real leader (persistent split-brain, no
// self-heal). Mirrors fleetMonitor/ingestQueueDrain/stagingFlusher.
let analyzerStopped = false;

// Creates the attack_chains table if it doesn't exist. Exported so it can be
// run eagerly at boot (so the attack-chain endpoints/seeder never hit a missing
// table during the ~10s before the analyzer's first cycle).
export async function ensureAttackChainsTable(): Promise<void> {
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS attack_chains (
      id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
      chain_name text NOT NULL,
      status text NOT NULL DEFAULT 'active',
      confidence real NOT NULL DEFAULT 0,
      observed_tactics jsonb NOT NULL DEFAULT '[]',
      observed_techniques jsonb NOT NULL DEFAULT '[]',
      predicted_next_tactics jsonb NOT NULL DEFAULT '[]',
      source_ips jsonb NOT NULL DEFAULT '[]',
      target_assets jsonb NOT NULL DEFAULT '[]',
      first_observed_at timestamp DEFAULT now(),
      last_activity_at timestamp DEFAULT now(),
      resolved_at timestamp,
      alert_ids jsonb NOT NULL DEFAULT '[]',
      offense_id varchar,
      attacker_profile text NOT NULL DEFAULT 'unknown',
      kill_chain_progress integer NOT NULL DEFAULT 0,
      created_at timestamp DEFAULT now(),
      updated_at timestamp DEFAULT now()
    )
  `);
    // A `pgTable` declared HERE rather than in shared/schema.ts is invisible to
    // `drizzle-kit push`, which only reads shared/schema.ts. Its `index(...)`
    // clauses are therefore decorative: nothing ever applies them, and the
    // declaration reads as a promise the database never made. Measured across
    // server/*.ts, 21 of 50 such indexes did not exist in a live database.
    // Created explicitly here, in the same DDL that creates the table.
    for (const ddl of [
      `CREATE INDEX IF NOT EXISTS idx_attack_chains_status ON attack_chains(status)`,
      `CREATE INDEX IF NOT EXISTS idx_attack_chains_last_activity ON attack_chains(last_activity_at)`,
    ]) {
      await db.execute(sql.raw(ddl)).catch(() => {});
    }
}

export function startAttackChainAnalyzer(): void {
  if (analyzerTimer) return;
  analyzerStopped = false;

  async function cycle() {
    try {
      // Create the table if it doesn't exist yet
      await ensureAttackChainsTable();

      // Age out chains nothing has touched. Only the manual status route ever
      // left `active`, so every chain the analyzer opened stayed active (and in
      // every find-existing scan, and on the UI's first page) forever.
      try {
        const aged: any = await db.execute(sql`
          UPDATE attack_chains SET status = 'resolved', resolved_at = now(), updated_at = now()
          WHERE status IN ('active', 'monitoring')
            AND last_activity_at < now() - make_interval(days => ${CHAIN_INACTIVITY_DAYS})
        `);
        const n = Number(aged?.rowCount ?? 0);
        if (n > 0) log.info(`[attack-chain] auto-resolved ${n} chain(s) with no activity for ${CHAIN_INACTIVITY_DAYS} days`);
      } catch (err: any) {
        log.warn(`[attack-chain] age-out failed: ${err?.message ?? String(err)}`);
      }

      // Paginate over ALL tenants: a single .limit(100) silently dropped every
      // tenant beyond the cap from attack-chain analysis, so their chain features
      // stayed 0 and a real attack in those tenants read as low-risk.
      const PAGE = 500;
      for (let offset = 0; ; offset += PAGE) {
        const page = await db.select({ id: tenants.id }).from(tenants)
          .orderBy(tenants.id).limit(PAGE).offset(offset);
        for (const tenant of page) {
          await analyzeAttackChains(tenant.id);
        }
        if (page.length < PAGE) break;
      }
    } catch (err) {
      const _e = err as any;
      const _c = _e?.cause?.message ?? '';
      log.error(`[attack-chain] Cycle error: ${_e?.message ?? String(err)}${_c ? ` | cause: ${_c}` : ''}`, { stack: _e?.stack });
    }

    // Don't re-arm if stop() ran while this cycle was in flight (the timer had
    // already fired, so stop's clearTimeout was a no-op) — otherwise a demoted
    // ex-leader keeps analyzing forever, racing the new leader with no self-heal.
    if (analyzerStopped) return;
    analyzerTimer = setTimeout(cycle, ANALYSIS_INTERVAL_MS).unref();
  }

  analyzerTimer = setTimeout(cycle, 10_000).unref(); // start after 10s
  log.info("[attack-chain] Analyzer started (5-minute cycle)");
}

export function stopAttackChainAnalyzer(): void {
  analyzerStopped = true;
  if (analyzerTimer) {
    clearTimeout(analyzerTimer);
    analyzerTimer = null;
  }
}
