/**
 * ExSIEM Causality Engine v1.0
 *
 * Builds attack chains by correlating alerts, BLADE anomalies, and logs
 * that share entities (IPs, users, hostnames). Identifies the root cause
 * event, maps the full attack zone, and reconstructs the timeline.
 *
 * HOW IT WORKS:
 *   1. CHAIN DISCOVERY — Groups related events by shared entities
 *      (source IP → destination IP → user → hostname) into causality chains.
 *      Events within a configurable time window that share entities are linked.
 *
 *   2. ROOT CAUSE — Finds the earliest event in each chain. This is the
 *      "chain origin" — the event that started the attack sequence.
 *      Uses MITRE kill chain ordering: earlier tactics = more likely root cause.
 *
 *   3. ATTACK ZONE — Maps all affected entities (IPs, users, hosts, services)
 *      within a chain. Shows the blast radius of the attack.
 *
 *   4. TIMELINE — Reconstructs the chronological sequence of events,
 *      mapping each to MITRE ATT&CK tactics for kill chain visualization.
 *
 *   5. PERSISTENCE — Writes discovered chains to attack_paths/nodes/edges
 *      tables for the Causality View UI and AI analyst to consume.
 *
 * RUNS:
 *   - On-demand via API (analyst triggers)
 *   - Every 10 minutes as a background cycle
 *   - Triggered by new high-severity offenses
 *
 * DATA SOURCES:
 *   - Alerts (from correlation engine)
 *   - BLADE anomalies (behavioral detections)
 *   - Security logs (supporting evidence)
 *   - Offenses (stitched alert groups)
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { db } from "./db";
import {
  alerts, uebaAnomalies, securityLogs, offenses,
  attackPaths, attackPathNodes, attackPathEdges,
  tenants, uebaUserProfiles,
} from "@shared/schema";
import { eq, and, desc, sql, gte, or, inArray } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { wsManager } from "./websocket";
import { probe, takeCapped } from "./sweepCoverage";
import { foldLogCategory } from "@shared/logCategory";

const log = createChildLogger("causality");

// ── Configuration ────────────────────────────────────────────────────────────

const CONFIG = {
  CYCLE_INTERVAL_MS: 10 * 60 * 1000,     // Run every 10 minutes
  CHAIN_WINDOW_HOURS: 24,                  // Events within 24h can be in same chain
  MIN_EVENTS_FOR_CHAIN: 3,                 // Need 3+ correlated events to form a chain
  MAX_CHAINS_PER_CYCLE: 20,                // Cap chains discovered per cycle
  EVIDENCE_LOG_LIMIT: 50,                  // Max supporting logs per chain
};

// MITRE tactic kill chain ordering (earlier = more likely root cause)
const TACTIC_ORDER: Record<string, number> = {
  "Reconnaissance": 1, "Resource Development": 2, "Initial Access": 3,
  "Execution": 4, "Persistence": 5, "Privilege Escalation": 6,
  "Defense Evasion": 7, "Credential Access": 8, "Discovery": 9,
  "Lateral Movement": 10, "Collection": 11, "Command and Control": 12,
  "Exfiltration": 13, "Impact": 14,
};

// The event sources feed lowercase category strings (alert.category enum,
// securityLogs.category, uebaAnomalies.anomalyCategory) — none of which match
// the title-cased TACTIC_ORDER keys directly. Map them to canonical tactic
// names so kill-chain ordering, phase labels, and attack-type classification
// actually work instead of every event landing at order 99.
const CATEGORY_TO_TACTIC: Record<string, string> = {
  // alert.category enum
  reconnaissance: "Reconnaissance",
  intrusion: "Initial Access",
  phishing: "Initial Access",
  malware: "Execution",
  data_exfil: "Exfiltration",
  dos: "Impact",
  // securityLogs.category values
  authentication: "Credential Access",
  credential_access: "Credential Access",
  execution: "Execution",
  persistence: "Persistence",
  lateral_movement: "Lateral Movement",
  exfiltration: "Exfiltration",
  defense_evasion: "Defense Evasion",
  privilege_escalation: "Privilege Escalation",
  discovery: "Discovery",
  collection: "Collection",
  command_and_control: "Command and Control",
  c2: "Command and Control",
  initial_access: "Initial Access",
  impact: "Impact",
  // uebaAnomalies.anomalyCategory values
  access: "Initial Access",
  data: "Collection",
  privilege: "Privilege Escalation",
};

// Normalize a raw category string to a canonical TACTIC_ORDER key ("" if unmapped)
function toTactic(raw: string | null | undefined): string {
  if (!raw) return "";
  if (TACTIC_ORDER[raw] !== undefined) return raw; // already canonical
  const key = foldLogCategory(raw);
  return CATEGORY_TO_TACTIC[key] ?? "";
}

// ── Types ────────────────────────────────────────────────────────────────────

interface ChainEvent {
  id: string;
  type: "alert" | "anomaly" | "log";
  timestamp: Date;
  title: string;
  description: string;
  severity: string;
  sourceIp?: string | null;
  destinationIp?: string | null;
  user?: string | null;
  hostname?: string | null;
  mitreTactic?: string;
  mitreTechnique?: string;
  killChainOrder: number;
  evidenceLogIds: string[];
}

interface CausalityChain {
  id: string;
  events: ChainEvent[];
  rootCause: ChainEvent;                // Earliest event / lowest kill chain
  affectedEntities: {
    ips: Set<string>;
    users: Set<string>;
    hosts: Set<string>;
  };
  attackZone: string[];                  // All entity identifiers in this chain
  killChainPhases: string[];             // MITRE tactics observed
  killChainProgression: number;          // How many phases of the kill chain covered
  severity: string;                      // Highest severity in chain
  startTime: Date;
  endTime: Date;
  confidence: number;                    // 0-1 how confident we are this is a real chain
}

// ── Entity Extraction ────────────────────────────────────────────────────────

// Values parsers emit for an ABSENT field. If these were treated as entities,
// every event sharing the placeholder (e.g. sourceIp "0.0.0.0", user "-") would
// be union-linked into one giant bogus causality chain — fabricating multi-stage
// incidents and burying real chains. So they must not identify an entity.
export const NON_ENTITY_VALUES = new Set(["", "-", "n/a", "na", "unknown", "null", "none", "undefined"]);
const NON_ENTITY_IPS = new Set(["0.0.0.0", "255.255.255.255", "::", "::1", "127.0.0.1"]);

export function usableEntity(val: string | null | undefined): string | null {
  if (val == null) return null;
  const t = String(val).trim();
  return t && !NON_ENTITY_VALUES.has(t.toLowerCase()) ? t : null;
}

// True when an IP is a loopback / unspecified / broadcast placeholder that must
// not identify an entity. Normalizes the common textual variants the compact
// NON_ENTITY_IPS set misses: Node dual-stack sockets emit IPv4-mapped IPv6
// ("::ffff:127.0.0.1"), and some parsers emit fully-expanded IPv6
// ("0:0:0:0:0:0:0:1"). Without this, a loopback logged in one of those forms
// slipped through and union-linked every event sharing it into one bogus chain.
export function isNonEntityIp(val: string): boolean {
  let ip = val.trim().toLowerCase();
  if (NON_ENTITY_IPS.has(ip)) return true;
  // IPv4-mapped IPv6 → re-check the embedded v4 (e.g. ::ffff:127.0.0.1 → 127.0.0.1).
  if (ip.startsWith("::ffff:")) {
    const v4 = ip.slice(7);
    if (NON_ENTITY_IPS.has(v4)) return true;
    ip = v4;
  }
  if (/^0(:0){7}$/.test(ip)) return true;   // expanded ::  (unspecified)
  if (/^(0:){7}0*1$/.test(ip)) return true; // expanded ::1 (loopback)
  return false;
}

export function extractEntities(event: ChainEvent): Set<string> {
  const entities = new Set<string>();
  const sip = usableEntity(event.sourceIp);
  if (sip && !isNonEntityIp(sip)) entities.add(`ip:${sip}`);
  const dip = usableEntity(event.destinationIp);
  if (dip && !isNonEntityIp(dip)) entities.add(`ip:${dip}`);
  const user = usableEntity(event.user);
  if (user) entities.add(`user:${user}`);
  const host = usableEntity(event.hostname);
  if (host && host.toLowerCase() !== "localhost") entities.add(`host:${host}`);
  return entities;
}

function entitiesOverlap(a: Set<string>, b: Set<string>): boolean {
  for (const entity of a) {
    if (b.has(entity)) return true;
  }
  return false;
}

// ── Chain Discovery (Union-Find / Connected Components) ──────────────────────

function buildChains(events: ChainEvent[]): CausalityChain[] {
  if (events.length === 0) return [];

  // Sort by timestamp
  events.sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime());

  // Union-Find for grouping related events
  const parent = new Map<number, number>();
  const rank = new Map<number, number>();

  function find(x: number): number {
    if (!parent.has(x)) { parent.set(x, x); rank.set(x, 0); }
    if (parent.get(x) !== x) parent.set(x, find(parent.get(x)!));
    return parent.get(x)!;
  }

  function union(x: number, y: number) {
    const px = find(x), py = find(y);
    if (px === py) return;
    const rx = rank.get(px)!, ry = rank.get(py)!;
    if (rx < ry) parent.set(px, py);
    else if (rx > ry) parent.set(py, px);
    else { parent.set(py, px); rank.set(px, rx + 1); }
  }

  // Extract entities for each event
  const eventEntities = events.map(e => extractEntities(e));

  // Link events that share entities within the time window
  const windowMs = CONFIG.CHAIN_WINDOW_HOURS * 3600000;
  for (let i = 0; i < events.length; i++) {
    for (let j = i + 1; j < events.length; j++) {
      const timeDiff = events[j].timestamp.getTime() - events[i].timestamp.getTime();
      if (timeDiff > windowMs) break; // Events sorted by time, so all subsequent are too far

      if (entitiesOverlap(eventEntities[i], eventEntities[j])) {
        union(i, j);
      }
    }
  }

  // Group events by their chain root
  const chainGroups = new Map<number, ChainEvent[]>();
  for (let i = 0; i < events.length; i++) {
    const root = find(i);
    if (!chainGroups.has(root)) chainGroups.set(root, []);
    chainGroups.get(root)!.push(events[i]);
  }

  // Build CausalityChain objects
  const chains: CausalityChain[] = [];

  for (const [, chainEvents] of chainGroups) {
    if (chainEvents.length < CONFIG.MIN_EVENTS_FOR_CHAIN) continue;

    // Sort by timestamp then by kill chain order
    chainEvents.sort((a, b) =>
      a.timestamp.getTime() - b.timestamp.getTime() ||
      a.killChainOrder - b.killChainOrder
    );

    // Root cause = earliest event with lowest kill chain position
    const rootCause = [...chainEvents].sort((a, b) =>
      a.killChainOrder - b.killChainOrder ||
      a.timestamp.getTime() - b.timestamp.getTime()
    )[0];

    // Collect affected entities
    const ips = new Set<string>();
    const users = new Set<string>();
    const hosts = new Set<string>();

    for (const e of chainEvents) {
      // Filter placeholder/non-entity values (0.0.0.0, 127.0.0.1, ::, …) the same
      // way chain LINKING does — otherwise they leak into the displayed attackZone /
      // affectedAssets and get persisted as attack_path_nodes (forensic noise).
      // Use isNonEntityIp (NOT the raw NON_ENTITY_IPS set) so this filters the
      // SAME way chain linking does in extractEntities — isNonEntityIp normalizes
      // IPv4-mapped/expanded IPv6 loopbacks (::ffff:127.0.0.1, 0:0:0:0:0:0:0:1),
      // which the compact-literal set misses. Otherwise a loopback slipped into
      // attackZone and was persisted as a "compromised" attack_path_nodes row.
      const sip = usableEntity(e.sourceIp);
      if (sip && !isNonEntityIp(sip)) ips.add(sip);
      const dip = usableEntity(e.destinationIp);
      if (dip && !isNonEntityIp(dip)) ips.add(dip);
      const usr = usableEntity(e.user);
      if (usr) users.add(usr);
      const hst = usableEntity(e.hostname);
      if (hst) hosts.add(hst);
    }

    // Kill chain coverage
    const tactics = [...new Set(chainEvents.map(e => e.mitreTactic).filter(Boolean))] as string[];
    const killChainProgression = tactics.length;

    // Severity = highest in chain
    const severityOrder = ["critical", "high", "medium", "low"];
    const severity = severityOrder.find(s => chainEvents.some(e => e.severity === s)) || "medium";

    // Confidence based on: event count, entity overlap, kill chain coverage
    const eventScore = Math.min(chainEvents.length / 10, 1) * 0.3;
    const entityScore = Math.min((ips.size + users.size + hosts.size) / 5, 1) * 0.3;
    const kcScore = Math.min(killChainProgression / 4, 1) * 0.4;
    const confidence = Math.round((eventScore + entityScore + kcScore) * 100) / 100;

    chains.push({
      id: `chain-${Date.now()}-${Math.random().toString(36).slice(2)}`,
      events: chainEvents,
      rootCause,
      affectedEntities: { ips, users, hosts },
      attackZone: [...ips].map(ip => `ip:${ip}`).concat([...users].map(u => `user:${u}`), [...hosts].map(h => `host:${h}`)),
      killChainPhases: tactics,
      killChainProgression,
      severity,
      startTime: chainEvents[0].timestamp,
      endTime: chainEvents[chainEvents.length - 1].timestamp,
      confidence,
    });
  }

  // Sort chains by severity then confidence
  const severityOrder = ["critical", "high", "medium", "low"];
  chains.sort((a, b) =>
    severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity) ||
    b.confidence - a.confidence
  );

  return chains.slice(0, CONFIG.MAX_CHAINS_PER_CYCLE);
}

// ── Data Collection: gather events from alerts + anomalies ───────────────────

async function collectEvents(tenantId: string): Promise<ChainEvent[]> {
  const windowStart = new Date(Date.now() - CONFIG.CHAIN_WINDOW_HOURS * 3600000);
  const events: ChainEvent[] = [];

  // 1. Alerts from correlation engine
  const recentAlerts = await db.select().from(alerts)
    .where(and(eq(alerts.tenantId, tenantId), gte(alerts.createdAt, windowStart)))
    .orderBy(desc(alerts.createdAt))
    .limit(500);

  for (const alert of recentAlerts) {
    const ips = (alert.description || "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    const techniques = alert.mitreTechniqueIds || [];
    const tactic = toTactic(alert.category) || alert.category || "";

    events.push({
      id: `alert:${alert.id}`,
      type: "alert",
      timestamp: new Date(alert.createdAt || Date.now()),
      title: alert.title || "Alert",
      description: (alert.description || "").substring(0, 500),
      severity: alert.severity || "medium",
      sourceIp: ips[0] || null,
      destinationIp: ips[1] || null,
      user: null,
      hostname: null,
      mitreTactic: tactic,
      mitreTechnique: techniques[0] || undefined,
      killChainOrder: TACTIC_ORDER[tactic] || 99,
      evidenceLogIds: alert.sourceLogIds || [],
    });
  }

  // 2. BLADE anomalies
  const recentAnomalies = await db.select().from(uebaAnomalies)
    .where(and(eq(uebaAnomalies.tenantId, tenantId), gte(uebaAnomalies.detectedAt, windowStart)))
    .orderBy(desc(uebaAnomalies.detectedAt))
    .limit(500);

  // Resolve userProfileId → username in one batch, so user-centric BLADE
  // detections carry a user entity. The "enriched from profile" step promised
  // below never existed: user-only anomalies (impossible_travel, data_staging,
  // mass_file_access, …) frequently have no sourceIp, so their entity set was
  // EMPTY — union-find singletons that could never join or seed a chain. An
  // insider tripping three user-keyed detections produced no attack path.
  const profileIds = [...new Set(recentAnomalies.map((a: any) => a.userProfileId).filter(Boolean))] as string[];
  const usernameByProfile = new Map<string, string>();
  if (profileIds.length > 0) {
    const profiles = await db.select({ id: uebaUserProfiles.id, username: uebaUserProfiles.username })
      .from(uebaUserProfiles)
      .where(inArray(uebaUserProfiles.id, profileIds));
    for (const p of profiles) usernameByProfile.set(p.id, p.username);
  }

  for (const anomaly of recentAnomalies) {
    const evidence = anomaly.evidenceData as any || {};
    events.push({
      id: `anomaly:${anomaly.id}`,
      type: "anomaly",
      timestamp: new Date(anomaly.detectedAt || Date.now()),
      title: `BLADE: ${anomaly.anomalyType}`,
      description: anomaly.description || "",
      severity: anomaly.severity || "medium",
      sourceIp: anomaly.sourceIp || null,
      destinationIp: null,
      user: (anomaly.userProfileId && usernameByProfile.get(anomaly.userProfileId)) || null,
      hostname: null,
      mitreTactic: toTactic(anomaly.anomalyCategory) || anomaly.anomalyCategory || "",
      mitreTechnique: evidence.mitreTechniqueId || undefined,
      killChainOrder: TACTIC_ORDER[toTactic(anomaly.anomalyCategory)] || 99,
      evidenceLogIds: anomaly.relatedLogIds || [],
    });
  }

  // 3. High-severity logs (threat_score > 7 or error level with security categories)
  const recentLogs = await db.select().from(securityLogs)
    .where(and(
      eq(securityLogs.tenantId, tenantId),
      gte(securityLogs.timestamp, windowStart),
      or(
        sql`${securityLogs.threatScore} >= 7`,
        and(eq(securityLogs.level, "error"), sql`${securityLogs.category} IN ('authentication', 'firewall', 'ids', 'edr', 'malware', 'threat', 'credential_access', 'execution', 'persistence', 'lateral_movement', 'exfiltration', 'defense_evasion')`)
      ),
    ))
    .orderBy(desc(securityLogs.timestamp))
    .limit(500);

  for (const logEntry of recentLogs) {
    events.push({
      id: `log:${logEntry.id}`,
      type: "log",
      timestamp: new Date(logEntry.timestamp || Date.now()),
      title: `${logEntry.source}: ${logEntry.category}`,
      description: (logEntry.message || "").substring(0, 500),
      severity: logEntry.level === "error" ? "high" : "medium",
      sourceIp: logEntry.sourceIp || null,
      destinationIp: logEntry.destinationIp || null,
      user: logEntry.user || null,
      hostname: null,
      mitreTactic: toTactic(logEntry.category) || logEntry.category || "",
      mitreTechnique: undefined,
      killChainOrder: TACTIC_ORDER[toTactic(logEntry.category)] || 99,
      evidenceLogIds: [logEntry.id],
    });
  }

  return events;
}

// ── Persist Chain to DB ──────────────────────────────────────────────────────

async function persistChain(chain: CausalityChain, tenantId: string): Promise<string | null> {
  try {
    // All three writes (path, nodes, edges) must succeed or fail together.
    // Inserting the path outside the transaction left an orphan path row whenever
    // the nodes/edges transaction rolled back.
    let pathId: string | null = null;
    await db.transaction(async (tx: typeof db) => {
      // Advisory lock on (tenantId, chainName) hash prevents concurrent workers
      // from inserting duplicate chains between the outer dedup check and this insert.
      const chainName = `Chain: ${chain.rootCause.title}`;
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${tenantId || ""} || ':' || ${chainName}))`);
      // 24 hours, not 1: collectEvents reads a 24-hour window and the chain name
      // is the (stable) root event's title, so a 1-hour dedup re-inserted the
      // same chain — rows, nodes, edges and a WebSocket event — every cycle
      // after the first hour for as long as the root stayed in the window.
      const recentDup = await tx.select({ id: attackPaths.id }).from(attackPaths)
        .where(and(
          eq(attackPaths.tenantId, tenantId),
          eq(attackPaths.name, chainName),
          sql`${attackPaths.createdAt} >= NOW() - interval '24 hours'`,
        )).limit(1);
      if (recentDup.length > 0) return; // concurrent worker beat us to it

      const [path] = await tx.insert(attackPaths).values({
        name: `Chain: ${chain.rootCause.title}`,
        description: `${chain.events.length} correlated events across ${chain.attackZone.length} entities. Kill chain: ${chain.killChainPhases.join(" → ")}. Root cause: ${chain.rootCause.title} at ${chain.rootCause.timestamp.toISOString()}.`,
        attackType: chain.killChainPhases.includes("Lateral Movement") ? "lateral_movement" :
                    chain.killChainPhases.includes("Exfiltration") ? "data_exfiltration" :
                    chain.killChainPhases.includes("Credential Access") ? "credential_theft" : "apt",
        severity: chain.severity,
        confidence: chain.confidence,
        startTime: chain.startTime,
        endTime: chain.endTime,
        isActive: true,
        totalNodes: chain.attackZone.length,
        totalEdges: chain.events.length - 1,
        affectedAssets: [...chain.affectedEntities.ips, ...chain.affectedEntities.hosts],
        killChainPhases: chain.killChainPhases,
        tenantId,
        generatedBy: "causality_engine",
        lastAnalyzedAt: new Date(),
      } as any).returning();

      if (!path) return;
      pathId = path.id;

      {
        const path = { id: pathId };  // shadow outer to keep remaining code unchanged
      // Build all node objects (MED-4: use indexOf to handle colon-containing values)
      const nodeData = chain.attackZone.map((entity, posX) => {
        const colonIdx = entity.indexOf(":");
        const type = entity.slice(0, colonIdx);
        const value = entity.slice(colonIdx + 1);
        return {
          entity,
          row: {
            attackPathId: path.id,
            nodeType: type === "ip" ? "host" : type === "user" ? "user" : "host",
            nodeLabel: value,
            ipAddress: type === "ip" ? value : null,
            hostname: type === "host" ? value : null,
            username: type === "user" ? value : null,
            isCompromised: true,
            riskScore: chain.severity === "critical" ? 90 : chain.severity === "high" ? 70 : 50,
            mitreTechniques: chain.events.filter(e =>
              (e.sourceIp === value || e.destinationIp === value || e.user === value || e.hostname === value) && e.mitreTechnique
            ).map(e => e.mitreTechnique!),
            positionX: posX * 200,
            positionY: (posX % 3) * 120 + 30,  // Deterministic staggered layout
          } as any,
        };
      });

      // Bulk insert nodes, get back IDs
      const nodeMap = new Map<string, string>(); // entity → nodeId
      if (nodeData.length > 0) {
        const insertedNodes = await tx.insert(attackPathNodes)
          .values(nodeData.map(n => n.row))
          .returning();
        insertedNodes.forEach((node: { id: string }, idx: number) => {
          nodeMap.set(nodeData[idx].entity, node.id);
        });
      }

      // Build all edge objects
      const edgeData: any[] = [];
      for (let i = 1; i < chain.events.length; i++) {
        const prev = chain.events[i - 1];
        const curr = chain.events[i];

        const prevEntity = prev.sourceIp ? `ip:${prev.sourceIp}` :
                          prev.user ? `user:${prev.user}` : null;
        const currEntity = curr.sourceIp ? `ip:${curr.sourceIp}` :
                          curr.destinationIp ? `ip:${curr.destinationIp}` :
                          curr.user ? `user:${curr.user}` : null;

        if (prevEntity && currEntity && nodeMap.has(prevEntity) && nodeMap.has(currEntity)) {
          edgeData.push({
            attackPathId: path.id,
            sourceNodeId: nodeMap.get(prevEntity)!,
            targetNodeId: nodeMap.get(currEntity)!,
            edgeType: curr.mitreTactic?.includes("Lateral") ? "lateral_movement" :
                      curr.mitreTactic?.includes("Credential") ? "credential_theft" :
                      curr.mitreTactic?.includes("Exfiltration") ? "data_access" : "network_connection",
            edgeLabel: `${curr.title} (${curr.mitreTactic || "unknown"})`,
            timestamp: curr.timestamp,
            technique: curr.mitreTechnique,
            tactic: curr.mitreTactic,
            confidence: chain.confidence,
            evidenceLogIds: curr.evidenceLogIds,
          });
        }
      }

      // Bulk insert edges
      if (edgeData.length > 0) {
        await tx.insert(attackPathEdges).values(edgeData);
      }
      } // end inner block (path shadow)
    });

    if (!pathId) return null;

    log.info("Chain persisted", {
      chainId: pathId, events: chain.events.length,
      entities: chain.attackZone.length, phases: chain.killChainPhases.length,
      severity: chain.severity, confidence: chain.confidence,
    });

    return pathId;
  } catch (err: any) {
    log.error(`Failed to persist chain: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
    return null;
  }
}

// ── Main Analysis Cycle ──────────────────────────────────────────────────────

export async function runCausalityAnalysis(tenantId?: string): Promise<{
  chainsDiscovered: number;
  totalEvents: number;
  tenants: number;
}> {
  let totalChains = 0;
  let totalEvents = 0;
  let tenantsProcessed = 0;

  try {
    const targetTenants = tenantId
      ? [{ id: tenantId }]
      // Cap the sweep like the sibling engines (attackChainPredictor 100,
      // breachLikelihood 200) so one very large fleet can't run unbounded.
      : takeCapped(
          await db.select({ id: tenants.id }).from(tenants).limit(probe(500)),
          500, "causality:tenants", "tenant",
        );

    for (const tenant of targetTenants) {
      tenantsProcessed++;

      // Per-tenant error isolation: without this a DB/transient error while
      // processing one tenant throws out of the loop and aborts causality
      // analysis for EVERY subsequent tenant that cycle (a consistently-erroring
      // tenant would permanently starve all tenants after it). Matches
      // attackChainPredictor / breachLikelihood, which isolate per tenant.
      try {
        // Collect events from all sources
        const events = await collectEvents(tenant.id);
        totalEvents += events.length;

        if (events.length < CONFIG.MIN_EVENTS_FOR_CHAIN) continue;

        // Discover chains using entity correlation
        const chains = buildChains(events);

        // Batch dedup check: fetch all existing chain names for this tenant in one query (N queries → 1)
        const candidateNames = chains.map(c => `Chain: ${c.rootCause.title}`);
        const existingNames = candidateNames.length > 0
          ? await db.select({ name: attackPaths.name })
              .from(attackPaths)
              .where(and(
                eq(attackPaths.tenantId, tenant.id),
                inArray(attackPaths.name, candidateNames),
                sql`${attackPaths.createdAt} >= NOW() - interval '24 hours'`,
              ))
          : [];
        const existingNameSet = new Set(existingNames.map((r: { name: string | null }) => r.name));

        // Persist chains to DB
        for (const chain of chains) {
          // CRIT-1: Skip duplicate chains created within the last hour
          const chainName = `Chain: ${chain.rootCause.title}`;
          if (existingNameSet.has(chainName)) continue; // skip duplicate

          const chainId = await persistChain(chain, tenant.id);

          if (chainId) {
            totalChains++;

            // WebSocket notify
            wsManager.broadcastToTenant(tenant.id, "attack_chain_discovered", {
              chainId,
              severity: chain.severity,
              events: chain.events.length,
              entities: chain.attackZone.length,
              phases: chain.killChainPhases,
              rootCause: chain.rootCause.title,
            });
          }
        }
      } catch (tenantErr: any) {
        log.warn(`Causality analysis failed for tenant ${tenant.id}, continuing: ${tenantErr?.message ?? String(tenantErr)}`);
      }
    }
  } catch (err: any) {
    log.error(`Causality analysis failed: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
  }

  if (totalChains > 0) {
    log.info("Causality analysis complete", { chains: totalChains, events: totalEvents, tenants: tenantsProcessed });
  }

  return { chainsDiscovered: totalChains, totalEvents, tenants: tenantsProcessed };
}

// ── On-Demand: Analyze a specific offense ────────────────────────────────────

export async function analyzeOffense(offenseId: string, tenantId: string): Promise<{
  chain: CausalityChain | null;
  chainId: string | null;
  rootCause: ChainEvent | null;
  timeline: ChainEvent[];
  attackZone: string[];
}> {
  const [offense] = await db.select().from(offenses)
    .where(and(eq(offenses.id, offenseId), eq(offenses.tenantId, tenantId)));

  if (!offense) return { chain: null, chainId: null, rootCause: null, timeline: [], attackZone: [] };

  // Collect events related to this offense's entities
  const events = await collectEvents(tenantId);

  // Filter to events that share entities with the offense
  const offenseIps = (offense.description || "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  const relevantEvents = events.filter(e =>
    offenseIps.some((ip: string) => e.sourceIp === ip || e.destinationIp === ip) ||
    (offense.source && (e.sourceIp === offense.source || e.hostname === offense.source))
  );

  // Order the timeline CHRONOLOGICALLY. collectEvents concatenates three newest-first
  // blocks (alerts, anomalies, logs), so relevantEvents inherits a non-chronological
  // order — the two early-return fallbacks below surface it directly to the `timeline`
  // API field, listing later effects before earlier causes. The successful-chain path
  // sorts inside buildChains (which re-sorts its own copy, so this is a no-op there);
  // sort ascending once here so every return path honors the "chronological" contract.
  relevantEvents.sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime());

  if (relevantEvents.length < CONFIG.MIN_EVENTS_FOR_CHAIN) {
    return { chain: null, chainId: null, rootCause: null, timeline: relevantEvents, attackZone: offenseIps };
  }

  const chains = buildChains(relevantEvents);
  if (chains.length === 0) {
    return { chain: null, chainId: null, rootCause: null, timeline: relevantEvents, attackZone: offenseIps };
  }

  const chain = chains[0]; // Most significant chain
  const chainId = await persistChain(chain, tenantId);

  // Link chain to offense
  if (chainId) {
    await db.update(attackPaths).set({ offenseId }).where(and(eq(attackPaths.id, chainId), eq(attackPaths.tenantId, tenantId))).catch((e: unknown) => log.warn(`Failed to link attack path to offense: ${(e as any)?.message ?? String(e)}`, { stack: (e as any)?.stack }));
  }

  return {
    chain,
    chainId,
    rootCause: chain.rootCause,
    timeline: chain.events,
    attackZone: chain.attackZone,
  };
}

// ── Background Cycle ─────────────────────────────────────────────────────────

let cycleTimer: NodeJS.Timeout | null = null;
let cycleRunning = false;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_causality = cycleWatch("causality", { limitMs: LONG_CYCLE_LIMIT_MS });
export function startCausalityEngine(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopCausalityEngine can only clear the most-recent handle.
  if (cycleTimer) return;
  log.info("Causality Engine starting", {
    cycleInterval: `${CONFIG.CYCLE_INTERVAL_MS / 60000}min`,
    chainWindow: `${CONFIG.CHAIN_WINDOW_HOURS}h`,
    minEvents: CONFIG.MIN_EVENTS_FOR_CHAIN,
  });

  function cycle() {
    // Reentrancy guard (same pattern as alertStitchingEngine): a causality run
    // walks recent events and persists chains with several DB round-trips, so a
    // cycle can exceed the 10-min interval on a busy install. Without this,
    // setInterval fired a second concurrent run over the same event window —
    // duplicate chains and doubled DB load. Skip a tick if the prior one is
    // still in flight.
    if (_watch_causality.busy(cycleRunning)) {
      log.info("Causality cycle still running — skipping this tick");
      return;
    }
    cycleRunning = true;
    runCausalityAnalysis().catch((e: any) => {
      const _c = e?.cause?.message ?? '';
      log.error(`Causality cycle error: ${e?.message ?? String(e)}${_c ? ` | cause: ${_c}` : ''}`, { stack: e?.stack });
    }).finally(() => { cycleRunning = false; });
  }

  // First run after 2 minutes
  setTimeout(cycle, 120_000).unref();
  cycleTimer = setInterval(cycle, CONFIG.CYCLE_INTERVAL_MS);
  cycleTimer.unref();
}

export function stopCausalityEngine(): void {
  if (cycleTimer) { clearInterval(cycleTimer); cycleTimer = null; }
  log.info("Causality Engine stopped");
}
