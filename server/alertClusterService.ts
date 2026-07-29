/**
 * Alert Clustering Service
 * Lightweight semantic clustering for SIEM alert deduplication.
 * Clusters alerts by: same category + similar source IP (same /24 subnet),
 * same normalized message pattern, and time proximity (last N hours).
 * No extra DB tables required — pure in-memory aggregation over security_logs.
 *
 * #StumpIndustriesLLC;)
 */

import { createHash } from "crypto";

export interface AlertCluster {
  clusterId: string;            // hash of (tenantId + normalized_message + category)
  tenantId: string;
  category: string;
  normalizedMessage: string;
  severity: string;             // highest severity in cluster
  count: number;
  sourceIps: string[];          // unique source IPs (up to 5 returned)
  firstSeen: Date;
  lastSeen: Date;
  representativeAlertId: string; // most recent alert ID
  sampleMessages: string[];     // up to 3 sample messages
}

// Severity ordering for picking the "highest" severity in a cluster
const SEVERITY_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  informational: 0,
};

/**
 * Normalize a log/alert message by stripping variable parts (IPs, ports,
 * hashes, timestamps, emails, PIDs) so semantically identical messages
 * collapse into the same cluster key.
 */
export function normalizeMessage(msg: string): string {
  return msg
    .replace(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g, "<IP>")           // IPv4 addresses
    .replace(/\b[0-9a-f]{32,64}\b/gi, "<HASH>")                            // MD5/SHA hashes
    .replace(/\bport\s+\d+/gi, "port <PORT>")                              // port numbers
    .replace(/\bpid\s+\d+/gi, "pid <PID>")                                 // PIDs
    .replace(/\b\d{4}-\d{2}-\d{2}T[\d:.Z]+/g, "<TIMESTAMP>")              // ISO timestamps
    .replace(/\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi, "<EMAIL>")    // email addresses
    .replace(/\s+/g, " ")
    .trim()
    .substring(0, 200);
}

/**
 * Extract /24 subnet key from an IP (e.g. "192.168.1.55" → "192.168.1")
 * Returns null if the input is not a valid IPv4 address.
 */
export function getSubnet24(ip: string): string | null {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/);
  return m ? `${m[1]}.${m[2]}.${m[3]}` : null;
}

/**
 * Build a stable cluster ID from tenantId + category + normalizedMessage +
 * /24 subnet. The subnet is part of the identity because normalizeMessage
 * rewrites every IPv4 to the literal "<IP>", so without it two alerts with
 * identical text but source IPs on different networks would collapse into
 * one cluster and hide the second attack source. Rows without a usable IP
 * share the "noip" bucket and group by message alone (per the clustering
 * contract on clusterAlerts).
 */
export function buildClusterId(
  tenantId: string,
  category: string,
  normalizedMessage: string,
  subnet: string | null = null,
): string {
  return createHash("sha256")
    .update(`${tenantId}:${category}:${normalizedMessage}:${subnet ?? "noip"}`)
    .digest("hex")
    .substring(0, 16);
}

/**
 * Raw row returned from the DB query used as input for clustering.
 */
export interface RawAlertRow {
  id: string;
  tenantId: string;
  title: string;
  description: string | null;
  severity: string;
  category: string;
  sourceIp: string | null;
  createdAt: Date | string;
}

/**
 * Cluster a flat list of alert rows into AlertCluster objects.
 * Two alerts belong to the same cluster when:
 *   - Same normalizedMessage (derived from title + description)
 *   - Same category
 *   - Same tenantId
 *   - (optional) Same /24 subnet — if both have IPs, they must share the subnet
 *     for subnet-based grouping; otherwise they are grouped by message alone.
 */
export function clusterAlerts(rows: RawAlertRow[]): AlertCluster[] {
  // Map from clusterId → mutable accumulator
  const clusters = new Map<
    string,
    {
      cluster: AlertCluster;
      subnetMap: Map<string, number>; // subnet → count, for deciding primary subnet
      allIps: Set<string>;
    }
  >();

  for (const row of rows) {
    const msgSource = (row.title || "") + " " + (row.description || "");
    const normalized = normalizeMessage(msgSource);
    const rowSubnet = row.sourceIp ? getSubnet24(row.sourceIp) : null;
    const clusterId = buildClusterId(row.tenantId, row.category, normalized, rowSubnet);

    const createdAt = row.createdAt instanceof Date ? row.createdAt : new Date(row.createdAt);

    if (!clusters.has(clusterId)) {
      clusters.set(clusterId, {
        cluster: {
          clusterId,
          tenantId: row.tenantId,
          category: row.category,
          normalizedMessage: normalized,
          severity: row.severity,
          count: 1,
          sourceIps: row.sourceIp ? [row.sourceIp] : [],
          firstSeen: createdAt,
          lastSeen: createdAt,
          representativeAlertId: row.id,
          sampleMessages: [msgSource.trim().substring(0, 300)],
        },
        subnetMap: new Map(),
        allIps: new Set(row.sourceIp ? [row.sourceIp] : []),
      });

      if (row.sourceIp) {
        const subnet = getSubnet24(row.sourceIp);
        if (subnet) {
          clusters.get(clusterId)!.subnetMap.set(subnet, 1);
        }
      }
    } else {
      const entry = clusters.get(clusterId)!;
      const c = entry.cluster;

      c.count += 1;

      // Track highest severity
      const curOrder = SEVERITY_ORDER[c.severity] ?? 0;
      const newOrder = SEVERITY_ORDER[row.severity] ?? 0;
      if (newOrder > curOrder) c.severity = row.severity;

      // Update time range
      if (createdAt < c.firstSeen) c.firstSeen = createdAt;
      if (createdAt > c.lastSeen) {
        c.lastSeen = createdAt;
        c.representativeAlertId = row.id; // most recent
      }

      // Collect IPs
      if (row.sourceIp && !entry.allIps.has(row.sourceIp)) {
        entry.allIps.add(row.sourceIp);
        const subnet = getSubnet24(row.sourceIp);
        if (subnet) {
          entry.subnetMap.set(subnet, (entry.subnetMap.get(subnet) ?? 0) + 1);
        }
      }

      // Keep up to 3 sample messages (unique)
      if (c.sampleMessages.length < 3) {
        const sample = msgSource.trim().substring(0, 300);
        if (!c.sampleMessages.includes(sample)) {
          c.sampleMessages.push(sample);
        }
      }
    }
  }

  // Finalise: copy allIps (limit 5) into cluster
  const result: AlertCluster[] = [];
  for (const { cluster, allIps } of clusters.values()) {
    cluster.sourceIps = Array.from(allIps).slice(0, 5);
    result.push(cluster);
  }

  // Sort: highest count first, then most-recent lastSeen first
  result.sort((a, b) => {
    if (b.count !== a.count) return b.count - a.count;
    return b.lastSeen.getTime() - a.lastSeen.getTime();
  });

  return result;
}
