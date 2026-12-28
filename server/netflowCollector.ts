// INTEGRATION REQUIRED - Add to server/index.ts:
// import { startNetflowCollector } from "./netflowCollector";
// startNetflowCollector(); // add in startWorker() after other starts

/**
 * ExSIEM NetFlow / IPFIX Collector
 *
 * Listens on UDP 2055 (NetFlow v5/v9) and UDP 4739 (IPFIX / NetFlow v10).
 * Parses incoming flow datagrams, computes threat scores, and persists flows
 * to the networkFlows table via drizzle-orm.
 */

import { setHealthFact } from "./nodeHealth";
import { flowPortClash } from "./lib/listenerPorts";
import { cycleWatch } from "./cycleWatch";
import dgram from "dgram";
import { createChildLogger } from "./logger";
const nfLog = createChildLogger("netflow");
import { db } from "./db";
import { tenants, DEFAULT_TENANT_ID, networkFlows } from "@shared/schema";
import { eq, asc } from "drizzle-orm";
import { randomUUID } from "crypto";

// The network_flows table is declared in shared/schema.ts (the canonical
// schema db:push creates), NOT here. It used to be defined inline in this
// module with only a best-effort boot-time CREATE TABLE that never ran unless
// the collector started — so a clean install had no network_flows relation and
// every /api/netflow endpoint returned 500 (Build 50 audit, B50-UI-001).
// Re-exported for existing importers.
export { networkFlows } from "@shared/schema";
export type { NetworkFlow } from "@shared/schema";

// ── Constants ────────────────────────────────────────────────────────────────

const NETFLOW_PORT = parseInt(process.env.NETFLOW_PORT ?? "2055", 10);
const IPFIX_PORT   = parseInt(process.env.IPFIX_PORT   ?? "4739", 10);

// RFC 1918 private ranges
const RFC1918_RANGES = [
  { start: ipToUint32("10.0.0.0"),    end: ipToUint32("10.255.255.255")    },
  { start: ipToUint32("172.16.0.0"),  end: ipToUint32("172.31.255.255")    },
  { start: ipToUint32("192.168.0.0"), end: ipToUint32("192.168.255.255")   },
];

// Common C2 ports
const C2_PORTS = new Set([4444, 1337, 31337, 8080, 9999, 6666, 1234, 54321]);

// Lateral movement detection: track per-src connections in a 60s window
interface SrcTracker {
  dstPorts: Set<number>;
  dstHosts: Set<string>;
  intHosts: Set<string>; // distinct RFC1918 destination hosts (horizontal-scan signal)
  windowStart: number; // EVENT time (see evtAnchorMs in computeThreatScore)
  lastSeen: number;    // wall clock, for the staleness prune
}
const lateralTrackers = new Map<string, SrcTracker>();

// Beaconing detection: track inter-connection times per src→dst pair
interface BeaconTracker {
  times: number[];   // epoch ms of each connection (EVENT time — see evtAnchorMs in computeThreatScore)
  lastSeen: number;  // wall clock, for the staleness prune
}
const beaconTrackers = new Map<string, BeaconTracker>();

// Hard entry cap for the tracker maps. Keys are srcIp / src|dst|port taken
// straight from the (spoofable, unauthenticated) NetFlow record, so a single
// UDP sender can enumerate up to 2^32 distinct keys. The 5-minute staleness
// prune below never fires on entries kept fresh by an ongoing flood, so without
// a size cap RSS grows without bound → OOM. Evict oldest-first (Map preserves
// insertion order) once the cap is reached.
const MAX_TRACKER_ENTRIES = 200_000;
// Per-tracker Set cap. The REAL memory bound is MAX_TRACKER_ENTRIES x 3 sets x this
// value, and the keys come straight from spoofable, unauthenticated NetFlow records
// whose 5-minute staleness prune never fires while a flood keeps them fresh — so a
// 10k cap meant a theoretical ~6e9 retained Set members (~1 GB RSS reachable with a
// few minutes of spoofed traffic). The detectors below only ever compare .size
// against 5 and 15, so nothing above a small ceiling can change a verdict: 64 keeps
// generous headroom and cuts the worst case by ~156x per tracker.
const SCAN_SET_MAX = 64;
function capInsert<V>(map: Map<string, V>, key: string, value: V): void {
  if (!map.has(key) && map.size >= MAX_TRACKER_ENTRIES) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, value);
}

// Prune stale trackers every 5 minutes to prevent unbounded memory growth
setInterval(() => {
  const cutoff = Date.now() - 300_000;
  for (const [k, v] of lateralTrackers) { if (v.lastSeen < cutoff) lateralTrackers.delete(k); }
  for (const [k, v] of beaconTrackers)  { if (v.lastSeen < cutoff) beaconTrackers.delete(k); }
}, 300_000).unref();

// Template cache for NetFlow v9 / IPFIX
const templateCache: Map<string, Map<number, any>> = new Map();
/** Bounds on attacker-influenced template state (all from unauthenticated UDP). */
const MAX_EXPORTERS = 1000;
const MAX_TEMPLATES_PER_EXPORTER = 256;
const MAX_TEMPLATE_FIELDS = 512;
const MAX_TEMPLATES_TOTAL = 16_384;
let templateTotal = 0;
let templatesRejected = 0;
export function getNetflowTemplateStats() { return { exporters: templateCache.size, templates: templateTotal, templatesRejected }; }
function evictOldestExporter(keep?: string): void {
  for (const k of templateCache.keys()) {
    if (k === keep) continue;
    templateTotal -= templateCache.get(k)!.size;
    templateCache.delete(k);
    return;
  }
}

// UDP sockets (module-level so they can be stopped)
let sock2055: dgram.Socket | null = null;
let sock4739: dgram.Socket | null = null;

// Lazy-loaded first tenant ID
let firstTenantId: string | null = null;

// ── Helpers ──────────────────────────────────────────────────────────────────

function ipToUint32(ip: string): number {
  const parts = ip.split(".").map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function uint32ToIp(n: number): string {
  return [
    (n >>> 24) & 0xff,
    (n >>> 16) & 0xff,
    (n >>> 8)  & 0xff,
    n          & 0xff,
  ].join(".");
}

// v9/IPFIX numeric fields (octet/packet counters, switched-times) are often
// 5–8 bytes wide, which the generic field reader returns as a hex STRING
// (readUIntBE only handles ≤6 bytes safely). Coerce to a number at the point
// of use so a hex-string value doesn't silently corrupt byte/packet counts,
// or — via `epochMs - sysUptime + first` string-concatenation — turn a flow's
// start/end timestamp into an Invalid Date.
function toNum(v: number | string | undefined | null): number {
  if (typeof v === "number") return v;
  if (typeof v === "string") { const n = parseInt(v, 16); return Number.isFinite(n) ? n : 0; }
  return 0;
}

// Build a Date that can never be Invalid. An 8-byte switched-time field from a hostile
// template decodes to a value like 1.8e19 (> the 8.64e15 max JS timestamp); new Date()
// of it is Invalid, and pg's toISOString() serialization then throws — dropping the
// ENTIRE flush batch (incl. co-buffered legitimate flows). Clamp to the valid range.
function safeDate(ms: number): Date {
  return (Number.isFinite(ms) && Math.abs(ms) <= 8.64e15) ? new Date(ms) : new Date(0);
}

function isRfc1918(ip: string): boolean {
  // IPv6: the unique-local block fc00::/7 is the RFC 1918 analogue.
  if (ip.includes(":")) return /^f[cd][0-9a-f]{0,2}:/i.test(ip);
  try {
    const n = ipToUint32(ip);
    return RFC1918_RANGES.some(r => n >= r.start && n <= r.end);
  } catch {
    return false;
  }
}

function protocolName(proto: number): string {
  if (proto === 6)  return "TCP";
  if (proto === 17) return "UDP";
  if (proto === 1)  return "ICMP";
  return "OTHER";
}

function flowDirection(srcIp: string, dstIp: string): string {
  const srcPrivate = isRfc1918(srcIp);
  const dstPrivate = isRfc1918(dstIp);
  if (srcPrivate && dstPrivate)  return "internal";
  if (srcPrivate && !dstPrivate) return "egress";
  if (!srcPrivate && dstPrivate) return "ingress";
  return "external";
}

async function getFirstTenantId(): Promise<string | null> {
  if (firstTenantId) return firstTenantId;
  try {
    // Deterministic resolution. The old `limit(1)` with no ORDER BY picked an
    // ARBITRARY tenant, so unauthenticated flows (this UDP listener has no
    // sender auth) landed in a nondeterministic tenant. Prefer a configured
    // collector tenant, then the shared default tenant, then the lexicographically
    // first tenant — never an unordered row. (A configured collector→tenant
    // allowlist bound to rinfo.address remains the correct long-term fix for the
    // unauthenticated-injection exposure; this at least makes attribution stable.)
    const configured = process.env.NETFLOW_TENANT_ID;
    if (configured) {
      const [row] = await db.select({ id: tenants.id }).from(tenants).where(eq(tenants.id, configured)).limit(1);
      if (row) { firstTenantId = row.id; return firstTenantId; }
    }
    const [def] = await db.select({ id: tenants.id }).from(tenants).where(eq(tenants.id, DEFAULT_TENANT_ID)).limit(1);
    if (def) { firstTenantId = def.id; return firstTenantId; }
    const [first] = await db.select({ id: tenants.id }).from(tenants).orderBy(asc(tenants.id)).limit(1);
    if (first) firstTenantId = first.id;
  } catch {
    // DB not ready yet — will retry on next flow
  }
  return firstTenantId;
}

// ── Threat scoring ────────────────────────────────────────────────────────────

interface FlowData {
  srcIp:    string;
  dstIp:    string;
  srcPort:  number;
  dstPort:  number;
  protocol: number;
  bytes:    number;
  packets:  number;
  durationMs: number;
  tcpFlags: number;
  /** The flow's OWN record time (epoch ms, from flowEndAt/flowStartAt). Absent/invalid → arrival time. */
  eventTimeMs?: number;
}

// Windowed-detector time constants (exported for tests).
export const SCAN_WINDOW_MS = 60_000;        // port-scan burst window
// Slowest detectable beacon: mean interval < 600s over ≥5 samples ≈ 40 min of
// history — 1h covers it with margin; anything older can't shape a live verdict.
export const BEACON_MAX_AGE_MS = 3_600_000;
const MAX_FUTURE_SKEW_MS = 120_000;          // tolerate modest exporter clock skew

// Exported for tests (`now` injectable, matching ingestThreatScoring's convention).
export function computeThreatScore(f: FlowData, now: number = Date.now()): { score: number; tags: string[] } {
  let score = 0;
  const tags: string[] = [];

  // ── Event-time anchor for the windowed detectors below (port-scan, beaconing).
  // Mirrors realtimePipeline.ts fireIfThresholdMet's `evtAnchorMs` convention:
  // anchor on the record's own event time when present/valid, fall back to
  // arrival wall-clock otherwise. The old code keyed both detectors on
  // Date.now() ARRIVAL time, so a replayed/backfilled/delayed batch collapsed
  // into one wall-clock instant — fabricating regular ~0-1ms "beacon" intervals
  // (cv≈0 → false C2 tag) and false port-scan "bursts" out of flows that were
  // hours apart in event time, while masking genuine event-time cadence.
  // Far-future stamps are clamped so a hostile exporter can't wedge a window
  // anchor ahead of the clock.
  const rawEvt = f.eventTimeMs;
  const evtAnchorMs = (typeof rawEvt === "number" && Number.isFinite(rawEvt) && rawEvt > 0)
    ? Math.min(rawEvt, now + MAX_FUTURE_SKEW_MS)
    : now;

  // SSH brute force: dst port 22, many packets in short time
  if (f.dstPort === 22 && f.packets > 100 && f.durationMs < 60_000) {
    score += 3;
    tags.push("ssh-brute-force");
  }

  // Common C2 ports
  if (C2_PORTS.has(f.dstPort)) {
    score += 4;
    tags.push("c2-port");
  }

  // Large exfiltration: > 100 MB in a single flow
  if (f.bytes > 100 * 1024 * 1024) {
    score += 3;
    tags.push("large-transfer");
  }

  // DNS tunneling: port 53 with large payload
  if (f.dstPort === 53 && f.bytes > 10_240) {
    score += 3;
    tags.push("dns-tunneling");
  }

  // RFC1918 to external with large bytes
  if ((isRfc1918(f.srcIp) || isRfc1918(f.dstIp)) && f.bytes > 1_048_576) {
    const dir = flowDirection(f.srcIp, f.dstIp);
    if (dir === "egress" || dir === "ingress") {
      score += 2;
      tags.push("rfc1918-large-transfer");
    }
  }

  // ICMP with large payload (potential tunneling)
  if (f.protocol === 1 && f.bytes > 65_536) {
    score += 2;
    tags.push("icmp-large");
  }

  // East-west lateral movement: RFC1918 → RFC1918 on sensitive ports
  const lateralPorts = new Set([135, 137, 138, 139, 445, 3389, 5985, 5986, 22, 23, 3306, 5432, 1521, 6379, 27017]);
  if (isRfc1918(f.srcIp) && isRfc1918(f.dstIp) && lateralPorts.has(f.dstPort)) {
    score += 3;
    tags.push("lateral-movement-port");
  }

  // Port scan detection: one src hitting many dst ports in the current 60s window
  // (event-time anchored — see evtAnchorMs above).
  // Event-time floor: a flow whose record time is older than the scan window
  // (measured against wall clock) cannot be part of a LIVE burst — replayed /
  // backfilled historical flows must neither inflate nor roll the live tracker.
  if (evtAnchorMs >= now - SCAN_WINDOW_MS) {
    let tracker = lateralTrackers.get(f.srcIp);
    // Roll the 60s window (in event time). Without this the sets only grew (pruned
    // solely by a 5-min staleness sweep that never fires while flows keep arriving),
    // so a busy NAT gateway / proxy / web server that legitimately touched ≥15 ports
    // over minutes stayed PERMANENTLY tagged port-scan until a ≥5-min idle gap.
    if (!tracker || evtAnchorMs - tracker.windowStart > SCAN_WINDOW_MS) {
      tracker = { dstPorts: new Set(), dstHosts: new Set(), intHosts: new Set(), windowStart: evtAnchorMs, lastSeen: now };
    }
    if (tracker.dstPorts.size < SCAN_SET_MAX) tracker.dstPorts.add(f.dstPort);
    if (tracker.dstHosts.size < SCAN_SET_MAX) tracker.dstHosts.add(f.dstIp);
    // Distinct INTERNAL destinations only — the horizontal-scan signal. Scoping to
    // RFC1918 keeps ordinary high-fanout browsing (a browser opening ≥15 external
    // CDN hosts on 443 while loading a page) from tripping the many-hosts branch.
    if (isRfc1918(f.dstIp) && tracker.intHosts.size < SCAN_SET_MAX) tracker.intHosts.add(f.dstIp);
    tracker.lastSeen = now; // the staleness prune above is a wall-clock concept
    capInsert(lateralTrackers, f.srcIp, tracker);
    if (tracker.dstPorts.size >= 15) {
      score += 4;
      tags.push("port-scan"); // vertical scan: one source, many ports
    } else if (tracker.intHosts.size >= 15) {
      // Horizontal scan: one source sweeping a single/few service port(s) across
      // MANY distinct INTERNAL hosts (classic subnet recon — e.g. probing tcp/445
      // or tcp/22 across a /24). A true single-port sweep has dstPorts.size == 1, so
      // the block-scan branch below (which requires ≥5 DISTINCT PORTS) never fired
      // for it and it produced NO signal at all — the exact pattern this tag names.
      score += 4;
      tags.push("horizontal-scan");
    } else if (tracker.dstPorts.size >= 5 && tracker.dstHosts.size >= 5) {
      // Block scan: several ports across several hosts (kept for back-compat).
      score += 3;
      tags.push("horizontal-scan");
    }
  }

  // Beaconing: regular-interval outbound connections (C2 callback pattern).
  // Intervals are measured in EVENT time, so a delayed/batched export keeps its
  // true cadence instead of collapsing into near-zero arrival intervals.
  // Event-time floor: flows older than BEACON_MAX_AGE_MS (vs wall clock) are
  // ignored so ancient replays can't pollute a live pair's history.
  if (evtAnchorMs >= now - BEACON_MAX_AGE_MS) {
    const pairKey = `${f.srcIp}|${f.dstIp}|${f.dstPort}`;
    const beacon = beaconTrackers.get(pairKey) ?? { times: [], lastSeen: 0 };
    beacon.times.push(evtAnchorMs);
    beacon.lastSeen = now; // wall clock — pairs with the staleness prune above
    if (beacon.times.length > 20) beacon.times.shift();
    if (beacon.times.length >= 5) {
      // Batched exports may deliver flows out of event-time order; sort a copy so
      // intervals are true gaps, never negative.
      const ts = [...beacon.times].sort((a, b) => a - b);
      const intervals: number[] = [];
      for (let i = 1; i < ts.length; i++) intervals.push(ts[i] - ts[i - 1]);
      const mean = intervals.reduce((a, b) => a + b, 0) / intervals.length;
      const variance = intervals.reduce((a, b) => a + (b - mean) ** 2, 0) / intervals.length;
      const cv = mean > 0 ? Math.sqrt(variance) / mean : 1;
      if (cv < 0.1 && mean < 600_000) {
        score += 5;
        tags.push("beaconing");
      }
    }
    capInsert(beaconTrackers, pairKey, beacon);
  }

  return { score, tags };
}

// ── NetFlow v5 parser ─────────────────────────────────────────────────────────

interface Nf5Flow {
  srcIp:      string;
  dstIp:      string;
  nexthop:    string;
  input:      number;
  output:     number;
  packets:    number;
  bytes:      number;
  first:      number;
  last:       number;
  srcPort:    number;
  dstPort:    number;
  tcpFlags:   number;
  protocol:   number;
  tos:        number;
  srcAsn:     number;
  dstAsn:     number;
  srcMask:    number;
  dstMask:    number;
}

function parseNetflowV5(buf: Buffer, senderIp: string): void {
  if (buf.length < 24) return;

  // Header
  const version     = buf.readUInt16BE(0);
  const count       = buf.readUInt16BE(2);
  const sysUptime   = buf.readUInt32BE(4);   // ms since router boot
  const unixSecs    = buf.readUInt32BE(8);
  // const unixNsecs  = buf.readUInt32BE(12);
  // const flowSeq    = buf.readUInt32BE(16);
  // const engineType = buf.readUInt8(20);
  // const engineId   = buf.readUInt8(21);

  if (version !== 5) return;

  const epochMs = unixSecs * 1000;

  for (let i = 0; i < count; i++) {
    const offset = 24 + i * 48;
    if (offset + 48 > buf.length) break;

    const flow: Nf5Flow = {
      srcIp:    uint32ToIp(buf.readUInt32BE(offset)),
      dstIp:    uint32ToIp(buf.readUInt32BE(offset + 4)),
      nexthop:  uint32ToIp(buf.readUInt32BE(offset + 8)),
      input:    buf.readUInt16BE(offset + 12),
      output:   buf.readUInt16BE(offset + 14),
      packets:  buf.readUInt32BE(offset + 16),
      bytes:    buf.readUInt32BE(offset + 20),
      first:    buf.readUInt32BE(offset + 24),  // uptime ms when flow started
      last:     buf.readUInt32BE(offset + 28),  // uptime ms when flow ended
      srcPort:  buf.readUInt16BE(offset + 32),
      dstPort:  buf.readUInt16BE(offset + 34),
      // pad1     offset+36
      tcpFlags: buf.readUInt8(offset + 37),
      protocol: buf.readUInt8(offset + 38),
      tos:      buf.readUInt8(offset + 39),
      srcAsn:   buf.readUInt16BE(offset + 40),
      dstAsn:   buf.readUInt16BE(offset + 42),
      srcMask:  buf.readUInt8(offset + 44),
      dstMask:  buf.readUInt8(offset + 45),
      // pad2     offset+46
    };

    // Duration from uptime offsets
    const durationMs = flow.last >= flow.first ? flow.last - flow.first : 0;

    // Absolute timestamps using epochMs and uptime offsets
    const flowStartMs = epochMs - sysUptime + flow.first;
    const flowEndMs   = epochMs - sysUptime + flow.last;

    persistFlow({
      senderIp,
      version: 5,
      flow,
      durationMs,
      flowStartAt: new Date(flowStartMs),
      flowEndAt:   new Date(flowEndMs),
    });
  }
}

// ── NetFlow v9 parser ─────────────────────────────────────────────────────────

interface Nf9Header {
  version:      number;
  count:        number;
  sysUptime:    number;
  unixSecs:     number;
  packageSeq:   number;
  sourceId:     number;
}

function parseNetflowV9(buf: Buffer, senderIp: string, ipfix = false): void {
  if (buf.length < 20) return;

  const hdr: Nf9Header = {
    version:    buf.readUInt16BE(0),
    count:      buf.readUInt16BE(2),
    sysUptime:  buf.readUInt32BE(4),
    unixSecs:   buf.readUInt32BE(8),
    packageSeq: buf.readUInt32BE(12),
    sourceId:   buf.readUInt32BE(16),
  };

  if (hdr.version !== 9) return;

  const cacheKey = `${senderIp}:${hdr.sourceId}`;
  if (!templateCache.has(cacheKey)) {
    if (templateCache.size >= MAX_EXPORTERS) {
      evictOldestExporter();
    }
    templateCache.set(cacheKey, new Map());
  }
  const tplMap = templateCache.get(cacheKey)!;

  let pos = 20;
  while (pos + 4 <= buf.length) {
    const flowSetId = buf.readUInt16BE(pos);
    const flowSetLen = buf.readUInt16BE(pos + 2);
    if (flowSetLen < 4 || pos + flowSetLen > buf.length) break;

    // Template Set ID differs between v9 (0) and IPFIX/v10 (2); options
    // template is 1 (v9) / 3 (IPFIX). parseIpfix reuses this parser, so accept
    // both — without ID 2 every IPFIX template fell through and its data sets
    // could never resolve, dropping 100% of IPFIX flows. v9 exporters never
    // emit 2/3, so there is no cross-version ambiguity.
    if (flowSetId === 0 || flowSetId === 2) {
      // Template FlowSet
      let tPos = pos + 4;
      while (tPos + 4 <= pos + flowSetLen) {
        const templateId = buf.readUInt16BE(tPos);
        const fieldCount = buf.readUInt16BE(tPos + 2);
        tPos += 4;
        // fieldCount is a wire uint16 from an unauthenticated datagram. Real
        // exporters use tens of fields; a 64 KB datagram can declare ~16k per
        // template, and (per-exporter cap x exporter cap) that multiplied into
        // hundreds of GB of template objects. Beyond the cap the template — and
        // the rest of this flowset, whose layout it defines — is skipped.
        if (fieldCount > MAX_TEMPLATE_FIELDS) {
          templatesRejected++;
          break;
        }
        const fields: Array<{ type: number; length: number }> = [];
        for (let f = 0; f < fieldCount; f++) {
          if (tPos + 4 > pos + flowSetLen) break;
          const fType = buf.readUInt16BE(tPos);
          const fLen = buf.readUInt16BE(tPos + 2);
          tPos += 4;
          // IPFIX (flowSetId 2) enterprise field: the high bit of the type is set and a
          // 4-byte Private Enterprise Number FOLLOWS the type/length pair. It MUST be
          // consumed or `tPos` advances 4 bytes short and every subsequent field —
          // plus recordLen — desyncs, corrupting all data records for exporters that
          // emit enterprise fields (Cisco ASA, Palo Alto, nProbe, YAF). v9 (flowSetId
          // 0) has no enterprise concept.
          const isEnterprise = flowSetId === 2 && (fType & 0x8000) !== 0;
          if (isEnterprise) {
            if (tPos + 4 > pos + flowSetLen) break;
            tPos += 4; // skip the Private Enterprise Number
          }
          // Skip zero-length or excessively large fields to prevent readUIntBE(rPos, 0) crash
          if (fLen > 0 && fLen <= 65535) {
            // Store the type VERBATIM — do NOT mask the enterprise bit. Masking
            // 0x8000|id → id folded a vendor-private element into the IANA key space,
            // so an enterprise element whose 15-bit id overlaps a standard IANA id the
            // data-record mapper reads (e.g. 0x800C → 12 = destinationIPv4Address)
            // overwrote that field with vendor data (dstIp became the enterprise value).
            // The mapper only reads standard IANA ids (all < 256), so keeping the high
            // bit (>= 0x8000) leaves enterprise fields correctly UNread while still
            // reserving their byte width in the record stride.
            fields.push({ type: fType, length: fLen });
          }
        }
        // Bound the per-exporter template map. templateId is attacker-controlled
        // (0..65535) over unauthenticated UDP, and a single datagram can define
        // thousands of empty templates — without a cap one spoofed exporter fills
        // 2^16 entries and, across the 1000 cached exporters, OOMs the process.
        if (!tplMap.has(templateId)) {
          if (tplMap.size >= MAX_TEMPLATES_PER_EXPORTER) {
            const oldest = tplMap.keys().next().value;
            if (oldest !== undefined) { tplMap.delete(oldest); templateTotal--; }
          }
          // Global ceiling across exporters too: sourceId comes from the datagram,
          // so one sender can occupy every exporter slot without spoofing.
          while (templateTotal >= MAX_TEMPLATES_TOTAL && templateCache.size > 1) evictOldestExporter(cacheKey);
          templateTotal++;
        }
        tplMap.set(templateId, fields);
      }
    } else if (flowSetId === 1 || flowSetId === 3) {
      // Options Template (v9=1, IPFIX=3) — skip
    } else if (flowSetId >= 256) {
      // Data FlowSet
      const template = tplMap.get(flowSetId);
      if (!template) {
        // Template not yet seen — store raw for later (simplified: just skip)
        pos += flowSetLen;
        continue;
      }

      // An IPFIX field length of 0xFFFF (65535) is the RFC 7011 §7 variable-length
      // marker, NOT a literal 65535-byte field. The old code summed it into recordLen,
      // so recordLen ballooned past the flowset and the `dPos + recordLen <= end` loop
      // never ran — every record for exporters that emit a variable-length field
      // (Cisco ASA / Palo Alto / nProbe / YAF DPI: app/interface/URL/host strings) was
      // silently dropped. Handle both cases: fixed-width records keep the fast stride,
      // variable-length records are parsed with their per-record length prefixes.
      const varFieldCount = template.filter((f: any) => f.length === 65535).length;
      const hasVarLen  = varFieldCount > 0;
      const fixedLen   = template.reduce((sum: number, f: any) => sum + (f.length === 65535 ? 0 : f.length), 0);
      if (fixedLen === 0 && !hasVarLen) { pos += flowSetLen; continue; }

      const flowSetEnd = pos + flowSetLen;
      // A record needs at least the fixed portion plus one length octet per var field.
      const minRecord = fixedLen + varFieldCount;
      let dPos = pos + 4;
      while (dPos + minRecord <= flowSetEnd) {
        const record: Record<number, number | string> = {};
        let rPos = dPos;
        let recOk = true;
        for (const field of template) {
          let flen = field.length;
          if (flen === 65535) {
            // Variable-length: 1 octet length, or 0xFF followed by a 2-octet length.
            if (rPos + 1 > flowSetEnd) { recOk = false; break; }
            flen = buf.readUInt8(rPos); rPos += 1;
            if (flen === 255) {
              if (rPos + 2 > flowSetEnd) { recOk = false; break; }
              flen = buf.readUInt16BE(rPos); rPos += 2;
            }
          }
          if (rPos + flen > flowSetEnd) { recOk = false; break; }
          record[field.type] = flen === 0 ? 0
            : (flen <= 4 ? buf.readUIntBE(rPos, flen)
                         : buf.slice(rPos, rPos + flen).toString("hex"));
          rPos += flen;
        }
        // Stop on a truncated record; require forward progress to avoid an infinite loop.
        if (!recOk || rPos <= dPos) break;
        dPos = rPos;

        // Map IANA field types to v5-like structure
        // Type 8=SRC_ADDR, 12=DST_ADDR, 7=L4_SRC_PORT, 11=L4_DST_PORT
        // 4=PROTOCOL, 1=IN_BYTES, 2=IN_PKTS, 21=LAST_SWITCHED, 22=FIRST_SWITCHED
        // 27/28 = sourceIPv6Address/destinationIPv6Address: an IPv6 flow
        // carries no 8/12, and was stored as 0.0.0.0 -> 0.0.0.0.
        const srcIp = record[8] !== undefined ? uint32ToIp(record[8] as number) : (ipv6Of(record[27]) ?? "0.0.0.0");
        const dstIp = record[12] !== undefined ? uint32ToIp(record[12] as number) : (ipv6Of(record[28]) ?? "0.0.0.0");
        const proto  = toNum(record[4]);
        const bytes  = toNum(record[1]);
        const pkts   = toNum(record[2]);
        const first  = toNum(record[22]);
        const last   = toNum(record[21]);
        const durationMs = last >= first ? last - first : 0;

        const f5: Nf5Flow = {
          srcIp,
          dstIp,
          nexthop:  "0.0.0.0",
          input:    toNum(record[10]),
          output:   toNum(record[14]),
          packets:  pkts,
          bytes,
          first,
          last,
          srcPort:  toNum(record[7]),
          dstPort:  toNum(record[11]),
          tcpFlags: toNum(record[6]),
          protocol: proto,
          tos:      toNum(record[5]),
          srcAsn:   toNum(record[16]),
          dstAsn:   toNum(record[17]),
          srcMask:  toNum(record[9]),
          dstMask:  toNum(record[13]),
        };

        const epochMs = hdr.unixSecs * 1000;
        const span = ipfix ? ipfixFlowSpan(record, epochMs) : null;
        persistFlow({
          senderIp,
          version: 9,
          flow: f5,
          durationMs: span ? span.durationMs : durationMs,
          flowStartAt: span ? safeDate(span.startMs) : safeDate(epochMs - hdr.sysUptime + first),
          flowEndAt:   span ? safeDate(span.endMs)   : safeDate(epochMs - hdr.sysUptime + last),
        });
      }
    }

    pos += flowSetLen;
  }
}

/** A 16-octet field (hex, as the record mapper stores it) as an IPv6 address. */
function ipv6Of(v: number | string | undefined): string | undefined {
  if (typeof v !== "string" || !/^[0-9a-f]{32}$/i.test(v)) return undefined;
  try { return new URL(`http://[${v.match(/.{4}/g)!.join(":")}]/`).hostname.slice(1, -1); } catch { return undefined; }
}

/**
 * When an IPFIX flow started and ended.
 *
 * IPFIX has no sysUpTime in its header, so the v9 arithmetic this parser
 * reuses (`exportTime - sysUptime + FIRST_SWITCHED`) ran with sysUptime 0:
 * a flow carrying the uptime-relative 22/21 was dated exportTime PLUS the
 * exporter's uptime (days ahead on a box up for days), and a flow carrying the
 * absolute elements most IPFIX exporters send instead — flowStart/End
 * Milliseconds (152/153) or Seconds (150/151) — was dated to the export time
 * with a duration of 0. Read, in order: the absolute milliseconds, the absolute
 * seconds, the uptime-relative pair anchored on systemInitTimeMilliseconds
 * (160) when the exporter sends it, and failing all of those the relative pair
 * as a duration ending at the export time.
 */
function ipfixFlowSpan(record: Record<number, number | string>, exportMs: number): { startMs: number; endMs: number; durationMs: number } {
  const has = (id: number) => record[id] !== undefined;
  const abs = (ms: number, s: number): number | undefined =>
    has(ms) ? toNum(record[ms]) : has(s) ? toNum(record[s]) * 1000 : undefined;
  let startMs = abs(152, 150), endMs = abs(153, 151);
  if (has(160) && (has(22) || has(21))) {
    const init = toNum(record[160]);
    startMs ??= has(22) ? init + toNum(record[22]) : undefined;
    endMs ??= has(21) ? init + toNum(record[21]) : undefined;
  }
  if (startMs === undefined && endMs === undefined && has(22) && has(21)) {
    const d = Math.max(0, toNum(record[21]) - toNum(record[22]));
    return { startMs: exportMs - d, endMs: exportMs, durationMs: d };
  }
  endMs ??= startMs ?? exportMs;
  startMs ??= endMs;
  return { startMs, endMs, durationMs: Math.max(0, endMs - startMs) };
}

// ── IPFIX / NetFlow v10 (simplified — fall back to v9 parser paths) ───────────

function parseIpfix(buf: Buffer, senderIp: string): void {
  if (buf.length < 16) return;
  const version = buf.readUInt16BE(0);
  if (version !== 10) return;

  // IPFIX shares the same FlowSet structure as NetFlow v9; reuse parser
  // by synthesising a v9-compatible header into a new buffer.
  // IPFIX header layout (RFC 7011):
  //   0-1: version(10)  2-3: length  4-7: export_time  8-11: seq#  12-15: obs_domain
  // NetFlow v9 header layout:
  //   0-1: version(9)  2-3: count  4-7: sysUptime  8-11: unix_secs  12-15: seq#  16-19: sourceId
  const v9Hdr = Buffer.alloc(20);
  v9Hdr.writeUInt16BE(9, 0);                            // fake v9 version
  // Clamp to >=0: a malformed IPFIX length field (< 16, while the datagram itself is
  // >= 16 bytes per the guard above) would make this negative and throw RangeError in
  // writeUInt16BE, dropping an otherwise-parseable datagram. parseNetflowV9 never reads
  // this synthesised "count" (it iterates on buffer length), so a floor of 0 is harmless.
  v9Hdr.writeUInt16BE(Math.max(0, buf.readUInt16BE(2) - 16), 2);  // message length → count (approx)
  v9Hdr.writeUInt32BE(0, 4);                            // sysUptime (unknown)
  v9Hdr.writeUInt32BE(buf.readUInt32BE(4), 8);          // IPFIX export_time → v9 unix_secs
  v9Hdr.writeUInt32BE(buf.readUInt32BE(8), 12);         // IPFIX sequence_number → v9 seq#
  v9Hdr.writeUInt32BE(buf.readUInt32BE(12), 16);        // IPFIX obs_domain_id → v9 sourceId

  const rest = buf.slice(16);
  const combined = Buffer.concat([v9Hdr, rest]);
  parseNetflowV9(combined, senderIp, true);
}

// ── Persist to DB ─────────────────────────────────────────────────────────────

interface PersistArgs {
  senderIp:    string;
  version:     number;
  flow:        Nf5Flow;
  durationMs:  number;
  flowStartAt: Date;
  flowEndAt:   Date;
}

// Small in-memory batch buffer (flush every 500 ms or 200 flows)
const flushBuffer: any[] = [];
let flushTimer: NodeJS.Timeout | null = null;

const MAX_FLUSH_BUFFER = 5000;

// Only ONE insert may be outstanding at a time. persistFlow calls scheduledFlush
// synchronously every 200 rows and never awaits it, and the UDP socket is
// unauthenticated with no source allowlist — so a single sender can otherwise
// spawn thousands of concurrent db.insert() calls against the SHARED main pool
// (a handful of connections per worker). That saturates the pool used by auth,
// correlation and dashboards, turning an unauthenticated UDP flood into a
// whole-node outage. Serializing costs nothing here: the 500ms timer re-fires,
// and the buffer cap below bounds memory while an insert is in flight.
let flushInFlight = false;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_netflow_flush = cycleWatch("netflow-flush");
function scheduledFlush(): Promise<void> {
  if (flushBuffer.length === 0) return Promise.resolve();
  if (_watch_netflow_flush.busy(flushInFlight)) {
    // An insert is already running — let the debounce timer pick these up.
    if (!flushTimer) flushTimer = setTimeout(() => { flushTimer = null; void scheduledFlush().catch((e: any) => nfLog.warn(`scheduled flush failed: ${e?.message ?? String(e)}`)); }, 500);
    return Promise.resolve();
  }
  flushInFlight = true;
  const rows = flushBuffer.splice(0, flushBuffer.length);
  return db.insert(networkFlows)
    .values(rows)
    .then(() => {})
    .catch((err: any) => {
      nfLog.error(`DB insert error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      // Requeue the spliced batch (front, preserving order) so a transient DB
      // error / pool exhaustion doesn't silently DROP network flows — the next
      // timer retries. Cap the buffer so a sustained outage can't grow memory
      // without bound (drop oldest past the cap, matching the log path's bias).
      flushBuffer.unshift(...rows);
      if (flushBuffer.length > MAX_FLUSH_BUFFER) {
        flushBuffer.splice(0, flushBuffer.length - MAX_FLUSH_BUFFER);
      }
    })
    .finally(() => { flushInFlight = false; });
}

function persistFlow(args: PersistArgs): void {
  const { senderIp, version, flow, durationMs, flowStartAt, flowEndAt } = args;
  // The flow's own record time for the windowed detectors: prefer flow END (last
  // activity), fall back to start. Epoch-0/Invalid (safeDate's clamp of hostile
  // switched-time stamps) yields undefined → computeThreatScore anchors on arrival.
  const endMs = flowEndAt.getTime();
  const startMs = flowStartAt.getTime();
  const eventTimeMs = (Number.isFinite(endMs) && endMs > 0) ? endMs
                    : (Number.isFinite(startMs) && startMs > 0) ? startMs
                    : undefined;
  const { score, tags } = computeThreatScore({
    srcIp:    flow.srcIp,
    dstIp:    flow.dstIp,
    srcPort:  flow.srcPort,
    dstPort:  flow.dstPort,
    protocol: flow.protocol,
    bytes:    flow.bytes,
    packets:  flow.packets,
    durationMs,
    tcpFlags: flow.tcpFlags,
    eventTimeMs,
  });

  const row = {
    id:            randomUUID(),
    tenantId:      firstTenantId,
    collectorIp:   senderIp,
    srcIp:         flow.srcIp,
    dstIp:         flow.dstIp,
    srcPort:       flow.srcPort,
    dstPort:       flow.dstPort,
    protocol:      flow.protocol,
    protocolName:  protocolName(flow.protocol),
    bytes:         flow.bytes,
    packets:       flow.packets,
    durationMs,
    tcpFlags:      flow.tcpFlags,
    tos:           flow.tos,
    srcAsn:        flow.srcAsn,
    dstAsn:        flow.dstAsn,
    flowVersion:   version,
    flowDirection: flowDirection(flow.srcIp, flow.dstIp),
    threatScore:   score,
    isAnomalous:   score > 7,
    tags:          tags as any,
    flowStartAt,
    flowEndAt,
    createdAt:     new Date(),
  };

  flushBuffer.push(row);
  // Bound the buffer on the PUSH path too, not just in the DB-error handler.
  // While an insert is in flight (or the DB is slow) an unauthenticated flood
  // otherwise grows this array without limit. Drop oldest, matching the
  // error-path bias.
  if (flushBuffer.length > MAX_FLUSH_BUFFER) {
    flushBuffer.splice(0, flushBuffer.length - MAX_FLUSH_BUFFER);
  }

  // Flush immediately on 200 rows, otherwise schedule debounced flush
  if (flushBuffer.length >= 200) {
    if (flushTimer) { clearTimeout(flushTimer); flushTimer = null; }
    void scheduledFlush().catch((e: any) => nfLog.warn(`scheduled flush failed: ${e?.message ?? String(e)}`));
  } else if (!flushTimer) {
    flushTimer = setTimeout(() => { flushTimer = null; void scheduledFlush().catch((e: any) => nfLog.warn(`scheduled flush failed: ${e?.message ?? String(e)}`)); }, 500);
  }
}

// ── UDP listeners ─────────────────────────────────────────────────────────────

/** Flow listeners that failed to bind and are being retried — for health and tests. */
const _flowListenersDown = new Set<number>();
export function getNetflowListenersDown(): number[] { return [..._flowListenersDown]; }
let _flowStopped = false;

function createSocket(port: number, label: string, retryDelayMs = 0): dgram.Socket {
  // No SO_REUSEADDR: with it this socket could be bound to a port another UDP
  // listener is already reading — the syslog port, if the two were ever given
  // the same number — and would then be handed every datagram sent to it, with
  // no error on either side (syslogEarlyIntake.ts open()). A port in use now
  // fails the bind, which is reported and retried below.
  const sock = dgram.createSocket({ type: "udp4" });
  let bound = false;
  let retired = false;
  sock.once("listening", () => {
    bound = true;
    if (_flowListenersDown.delete(port)) nfLog.warn(`${label} port ${port} is open again`);
    setHealthFact(`listener_down:${port === NETFLOW_PORT ? "netflow" : "ipfix"}`, 0);
  });

  sock.on("error", (err: NodeJS.ErrnoException) => {
    if (bound) { nfLog.error(`${label} socket error: ${err.message}`, { port, stack: err.stack }); return; }
    // The bind failed: there is no listener. It used to be retried only for
    // EADDRINUSE and only until the wait reached 30 s — after about a minute
    // and a half the collector stayed closed until the process was restarted,
    // and the replacement socket was never the one stop() closed. Now: any
    // bind failure, retried for as long as the process runs.
    const next = Math.min(30_000, Math.max(retryDelayMs * 2, 3_000));
    _flowListenersDown.add(port);
    setHealthFact(`listener_down:${port === NETFLOW_PORT ? "netflow" : "ipfix"}`, _flowStopped ? 0 : 1);
    nfLog.error(`${label} port ${port} is NOT open (${err.code ?? err.message}) — no flows are accepted on it; trying again in ${next / 1000}s`);
    retired = true;
    try { sock.close(); } catch { /* never bound */ }
    setTimeout(() => {
      if (_flowStopped) return;
      const again = createSocket(port, label, next);
      if (port === NETFLOW_PORT) sock2055 = again; else sock4739 = again;
    }, next).unref();
  });
  // A socket that closes while it is still the collector's — not by stop(),
  // not by the retry above — is opened again.
  sock.on("close", () => {
    if (retired || _flowStopped) return;
    retired = true;
    _flowListenersDown.add(port);
    setHealthFact(`listener_down:${port === NETFLOW_PORT ? "netflow" : "ipfix"}`, 1);
    nfLog.error(`${label} port ${port} closed unexpectedly — opening it again`);
    setTimeout(() => {
      if (_flowStopped) return;
      const again = createSocket(port, label, 0);
      if (port === NETFLOW_PORT) sock2055 = again; else sock4739 = again;
    }, 1_000).unref();
  });

  sock.on("message", (msg: Buffer, rinfo: dgram.RemoteInfo) => {
    const senderIp = rinfo.address;
    if (msg.length < 2) return;

    // Drop flows received before the tenant ID has resolved — writing with
    // tenantId=null would make them invisible to all tenant-scoped queries.
    // getFirstTenantId() is idempotent and caches its result, so once it
    // resolves the next packet will succeed.
    if (!firstTenantId) {
      getFirstTenantId().catch(() => {});
      return;
    }

    try {
      const version = msg.readUInt16BE(0);
      if (version === 5) {
        parseNetflowV5(msg, senderIp);
      } else if (version === 9) {
        parseNetflowV9(msg, senderIp);
      } else if (version === 10) {
        parseIpfix(msg, senderIp);
      }
    } catch (err: any) {
      nfLog.warn(`NetFlow parse error from ${senderIp}: ${err?.message ?? String(err)}`);
    }
  });

  sock.bind(port, "0.0.0.0", () => {
    nfLog.info(`${label} collector listening`, { port });
  });

  return sock;
}

// ── Public API ────────────────────────────────────────────────────────────────

export function startNetflowCollector(): void {
  // Double-start guard: sockets bind with reuseAddr, so a second start would
  // open duplicate listeners (double-ingested flows) and orphan the prior
  // handles — stopNetflowCollector can only close the most-recent ones.
  if (sock2055 || sock4739) return;
  // No DDL here: network_flows is declared in shared/schema.ts and created by
  // the db:push/migration chain (migrations/0020_network_flows.sql covers the
  // supplemental-SQL path). The old best-effort boot-time CREATE TABLE only ran
  // when the collector started, which is exactly why clean installs shipped
  // without the relation.

  _flowStopped = false;
  // A flow port that is also the syslog port would take the syslog datagrams.
  const clash = flowPortClash({ netflow: NETFLOW_PORT, ipfix: IPFIX_PORT, syslog: parseInt(process.env.SYSLOG_PORT ?? "5514", 10), syslogEnabled: process.env.SYSLOG_ENABLED !== "false" });
  for (const c of clash) {
    _flowListenersDown.add(c.port);
    setHealthFact(`listener_down:${c.which}`, 1);
    nfLog.error(`${c.label} is configured on port ${c.port}, which is ${c.with} — it is NOT opened: one UDP port cannot serve both, and the second listener would take the first one's traffic. Give it a port of its own (${c.env}).`);
  }
  if (!clash.some((c) => c.which === "netflow")) sock2055 = createSocket(NETFLOW_PORT, "NetFlow v5/v9");
  if (!clash.some((c) => c.which === "ipfix")) sock4739 = createSocket(IPFIX_PORT,   "IPFIX/v10");

  // Pre-load tenant ID
  getFirstTenantId().catch(() => {});
}

export async function stopNetflowCollector(): Promise<void> {
  if (flushTimer) { clearTimeout(flushTimer); flushTimer = null; }
  await scheduledFlush(); // flush remaining rows

  _flowStopped = true;
  setHealthFact("listener_down:netflow", 0); setHealthFact("listener_down:ipfix", 0);
  if (sock2055) { try { sock2055.close(); } catch {} sock2055 = null; }
  if (sock4739) { try { sock4739.close(); } catch {} sock4739 = null; }
  nfLog.info("NetFlow collector stopped");
}
