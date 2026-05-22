/**
 * Real-time Syslog Receiver
 *
 * Listens on UDP + TCP (default port 5514 — no root needed; 514 requires root).
 * Supported formats: RFC 3164, RFC 5424
 *
 * High-throughput path:
 *   Parsed log entries are handed to BatchLogWriter instead of being written
 *   to PostgreSQL one-at-a-time.  The batch writer accumulates entries and
 *   performs a single bulk INSERT every 10–50 ms, enabling sustained 500K+ EPS
 *   without overwhelming the database.
 *
 * Configuration (env vars):
 *   SYSLOG_PORT   — default 5514
 *
 * Device configuration examples:
 *   rsyslog:   *.* @@host:5514  (TCP double-@)  or  *.* @host:5514  (UDP)
 *   syslog-ng: destination d_exsiem { tcp("host" port(5514)); };
 *   Cisco IOS: logging host <ip>  /  logging host transport udp port 5514
 *   Fluent Bit:[OUTPUT] Name syslog  Host <ip>  Port 5514  Mode tcp
 */

import dgram from "dgram";
import { createChildLogger } from "./logger";
const sysLog = createChildLogger("syslog");
import net from "net";
import { storage } from "./storage";
import { batchLogWriter } from "./batchLogWriter";
import { parseLogLine } from "./logParsers";
import { gateLog } from "./logGate";

const SYSLOG_PORT = parseInt(process.env.SYSLOG_PORT ?? "5514", 10);

// Visibility counters for dropped messages — readable via getSyslogStats()
export const syslogDropStats = {
  oversizedMessages:     0,
  tenantLookupFailed:    0,
  batchWriterDropped:    0,
  ipRateLimited:         0,  // UDP msgs dropped because source IP exceeded 10k/s
  ipConnectionLimited:   0,  // TCP connections rejected because source IP has 100+ open conns
};

interface ParsedSyslog {
  priority: number;
  facility: number;
  severity: number;
  timestamp: Date;
  hostname: string;
  appName: string;
  message: string;
  raw: string;
}

// Map RFC syslog severity (0-7) → securityLogs level enum
const SEVERITY_LEVEL: Record<number, "error" | "warn" | "info" | "debug"> = {
  0: "error",  // emergency
  1: "error",  // alert
  2: "error",  // critical
  3: "error",  // error
  4: "warn",   // warning
  5: "warn",   // notice
  6: "info",   // informational
  7: "debug",  // debug
};

const FACILITY_CATEGORY: Record<number, string> = {
  0: "kernel",   1: "user",    2: "mail",     3: "system",
  4: "security", 5: "syslog",  6: "printer",  7: "news",
  8: "uucp",     9: "clock",  10: "security", 11: "ftp",
  16: "local0",  17: "local1", 18: "local2",  19: "local3",
  20: "local4",  21: "local5", 22: "local6",  23: "local7",
};

// ── Syslog parser ────────────────────────────────────────────────────────────

function parseSyslogMessage(raw: string): ParsedSyslog | null {
  const text = raw.trim();
  if (!text) return null;

  // RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
  const rfc5424 = /^<(\d{1,3})>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s*(?:\[.*?\]\s*)?(.*)$/s;
  let m = text.match(rfc5424);
  if (m) {
    const pri = parseInt(m[1], 10);
    if (pri < 0 || pri > 191) return null; // RFC limits: 23 facilities × 8 severities
    return {
      priority: pri,
      facility: Math.floor(pri / 8),
      severity: pri % 8,
      timestamp: isNaN(Date.parse(m[3])) ? new Date() : new Date(m[3]),
      hostname: m[4] === "-" ? "unknown" : m[4],
      appName:  m[5] === "-" ? "unknown" : m[5],
      message:  m[6],
      raw:      text,
    };
  }

  // RFC 3164: <PRI>Mon DD HH:MM:SS HOSTNAME TAG: MSG
  const rfc3164 = /^<(\d{1,3})>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:]+)(?:\[\d+\])?:\s*(.*)$/s;
  m = text.match(rfc3164);
  if (m) {
    const pri = parseInt(m[1], 10);
    if (pri < 0 || pri > 191) return null; // RFC limits: 23 facilities × 8 severities
    const tsStr = `${m[2]} ${new Date().getFullYear()}`;
    return {
      priority: pri,
      facility: Math.floor(pri / 8),
      severity: pri % 8,
      timestamp: isNaN(Date.parse(tsStr)) ? new Date() : new Date(tsStr),
      hostname: m[3],
      appName:  m[4],
      message:  m[5],
      raw:      text,
    };
  }

  // Bare message — no PRI header; treat as info
  return {
    priority: 14,
    facility: 1,
    severity: 6,
    timestamp: new Date(),
    hostname: "unknown",
    appName:  "syslog",
    message:  text,
    raw:      text,
  };
}

// ── Tenant resolver (cached) ─────────────────────────────────────────────────
// At high EPS, resolving the tenant ID per-message is too expensive.
// We cache it and refresh every 60 seconds.

let cachedTenantId: string | null = null;
let tenantCacheTs = 0;
const TENANT_CACHE_TTL = 60_000;

async function resolveTenantId(): Promise<string | null> {
  if (cachedTenantId && Date.now() - tenantCacheTs < TENANT_CACHE_TTL) {
    return cachedTenantId;
  }
  try {
    const tenants = await (storage as any).getTenants?.();
    if (tenants && tenants.length > 0) {
      cachedTenantId = tenants[0].id;
      tenantCacheTs = Date.now();
      return cachedTenantId;
    }
  } catch { /* ignore */ }
  return null;
}

// ── Batch enqueue ────────────────────────────────────────────────────────────

// In-flight tenant resolution — avoid multiple concurrent DB lookups
let tenantResolutionPromise: Promise<string | null> | null = null;

function enqueueSyslogEntry(parsed: ParsedSyslog, sourceIp: string): void {
  const level    = SEVERITY_LEVEL[parsed.severity] ?? "info";
  const category = FACILITY_CATEGORY[parsed.facility] ?? "syslog";

  const doEnqueue = (tenantId: string, gate: Awaited<ReturnType<typeof gateLog>>) => {
    if (gate.action === 'drop') return;
    const accepted = batchLogWriter.enqueue({
      tenantId,
      source:          parsed.hostname,
      level:           gate.level,
      category:        gate.category,
      message:         gate.message,
      timestamp:       parsed.timestamp,
      sourceIp:        gate.parsedFields.sourceIp ?? sourceIp,
      destinationIp:   gate.parsedFields.destinationIp,
      port:            gate.parsedFields.port,
      protocol:        gate.parsedFields.protocol ?? "syslog",
      user:            gate.parsedFields.user,
      action:          gate.parsedFields.action,
      sourceAgentType: "syslog",
      rawPayload: {
        raw:        parsed.raw,
        facility:   parsed.facility,
        severity:   parsed.severity,
        appName:    parsed.appName || gate.parsedFields.application,
        hostname:   gate.parsedFields.hostname,
        parserUsed: gate.parserUsed,
        gateReason: gate.reason,
      },
    } as any);
    if (!accepted) syslogDropStats.batchWriterDropped++;
  };

  if (cachedTenantId) {
    const tid = cachedTenantId;
    // Fire-and-forget: gate runs async, never blocks the UDP/TCP receive loop
    gateLog(parsed.raw, parsed.hostname, level, category)
      .then(gate => doEnqueue(tid, gate))
      .catch(() => {});
    return;
  }

  // Cold path — need to resolve tenant first
  if (!tenantResolutionPromise) {
    tenantResolutionPromise = resolveTenantId().finally(() => {
      tenantResolutionPromise = null;
    });
  }
  tenantResolutionPromise.then(tenantId => {
    if (!tenantId) {
      syslogDropStats.tenantLookupFailed++;
      sysLog.warn(`[Syslog] Dropped message from ${sourceIp}: tenant resolution returned null (check SYSLOG_TENANT_ID env var)`);
      return;
    }
    return gateLog(parsed.raw, parsed.hostname, level, category)
      .then(gate => doEnqueue(tenantId, gate));
  }).catch(() => { syslogDropStats.tenantLookupFailed++; });
}

// Batch path — called from TCP handler when multiple lines arrive in one chunk
function enqueueSyslogBatch(entries: { parsed: ParsedSyslog; sourceIp: string }[]): void {
  if (entries.length === 0) return;
  if (entries.length === 1) {
    enqueueSyslogEntry(entries[0].parsed, entries[0].sourceIp);
    return;
  }

  const doEnqueueMany = (tenantId: string, gated: Array<{ parsed: ParsedSyslog; gate: Awaited<ReturnType<typeof gateLog>>; sourceIp: string }>) => {
    const batch = gated
      .filter(({ gate }) => gate.action !== 'drop')
      .map(({ parsed, gate, sourceIp }) => ({
        tenantId,
        source:          parsed.hostname,
        level:           gate.level,
        category:        gate.category,
        message:         gate.message,
        timestamp:       parsed.timestamp,
        sourceIp:        gate.parsedFields.sourceIp ?? sourceIp,
        destinationIp:   gate.parsedFields.destinationIp,
        port:            gate.parsedFields.port,
        protocol:        gate.parsedFields.protocol ?? "syslog",
        user:            gate.parsedFields.user,
        action:          gate.parsedFields.action,
        sourceAgentType: "syslog",
        rawPayload: {
          raw:        parsed.raw,
          facility:   parsed.facility,
          severity:   parsed.severity,
          appName:    parsed.appName || gate.parsedFields.application,
          hostname:   gate.parsedFields.hostname,
          parserUsed: gate.parserUsed,
          gateReason: gate.reason,
        },
      } as any));
    if (batch.length === 0) return;
    const { dropped } = batchLogWriter.enqueueMany(batch);
    syslogDropStats.batchWriterDropped += dropped;
  };

  const runGates = (tenantId: string) =>
    Promise.all(entries.map(({ parsed, sourceIp }) => {
      const level    = SEVERITY_LEVEL[parsed.severity] ?? "info";
      const category = FACILITY_CATEGORY[parsed.facility] ?? "syslog";
      return gateLog(parsed.raw, parsed.hostname, level, category)
        .then(gate => ({ parsed, gate, sourceIp }));
    })).then(gated => doEnqueueMany(tenantId, gated)).catch(() => {});

  if (cachedTenantId) {
    runGates(cachedTenantId);
    return;
  }

  if (!tenantResolutionPromise) {
    tenantResolutionPromise = resolveTenantId().finally(() => { tenantResolutionPromise = null; });
  }
  tenantResolutionPromise.then(tenantId => {
    if (!tenantId) {
      syslogDropStats.tenantLookupFailed += entries.length;
      return;
    }
    return runGates(tenantId);
  }).catch(() => { syslogDropStats.tenantLookupFailed += entries.length; });
}

// ── UDP / TCP handlers ───────────────────────────────────────────────────────

const MAX_MSG_BYTES = 65536; // 64 KB — generous for structured syslog, caps DoS

// Per-IP rate limiting to prevent DoS from a single source
const UDP_IP_RATE_LIMIT = 10_000;   // max msgs/sec per IP over UDP
const TCP_IP_MAX_CONNS  = 100;       // max concurrent TCP connections per IP

const _udpIpCounters = new Map<string, { count: number; resetAt: number }>();
const _tcpIpConns    = new Map<string, number>();

setInterval(() => {
  const now = Date.now();
  for (const [ip, e] of _udpIpCounters) { if (now >= e.resetAt) _udpIpCounters.delete(ip); }
}, 10_000).unref();

function checkUdpIpRate(ip: string): boolean {
  const now = Date.now();
  const e = _udpIpCounters.get(ip);
  if (!e || now >= e.resetAt) {
    _udpIpCounters.set(ip, { count: 1, resetAt: now + 1000 });
    return true;
  }
  if (++e.count > UDP_IP_RATE_LIMIT) {
    syslogDropStats.ipRateLimited++;
    return false;
  }
  return true;
}

function acquireTcpIpSlot(ip: string): boolean {
  const c = (_tcpIpConns.get(ip) ?? 0) + 1;
  if (c > TCP_IP_MAX_CONNS) { syslogDropStats.ipConnectionLimited++; return false; }
  _tcpIpConns.set(ip, c);
  return true;
}

function releaseTcpIpSlot(ip: string): void {
  const c = (_tcpIpConns.get(ip) ?? 1) - 1;
  if (c <= 0) _tcpIpConns.delete(ip);
  else _tcpIpConns.set(ip, c);
}

function handleRawMessage(data: Buffer, sourceIp: string): void {
  if (!checkUdpIpRate(sourceIp)) return; // per-IP UDP rate limit
  const text = data.toString("utf8");
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    if (line.length > MAX_MSG_BYTES) {
      syslogDropStats.oversizedMessages++;
      continue;
    }
    const parsed = parseSyslogMessage(line);
    if (parsed) enqueueSyslogEntry(parsed, sourceIp);
  }
}

let udpServer: dgram.Socket | null = null;
let tcpServer: net.Server | null = null;

export function startSyslogServer(): void {
  // ── UDP ──────────────────────────────────────────────────────────────────
  udpServer = dgram.createSocket({ type: "udp4", reuseAddr: true, reusePort: true } as any);

  udpServer.on("message", (msg, rinfo) => {
    handleRawMessage(msg, rinfo.address);
  });

  udpServer.on("error", (err) => {
    sysLog.error(`[Syslog] UDP error: ${err.message}`);
  });

  udpServer.bind(SYSLOG_PORT, "0.0.0.0", () => {
    // Increase receive buffer to handle burst traffic (8 MB)
    try { (udpServer as any).setRecvBufferSize?.(8 * 1024 * 1024); } catch {}
    sysLog.info(`[Syslog] UDP listener on port ${SYSLOG_PORT}`);
  });

  // ── TCP ──────────────────────────────────────────────────────────────────
  tcpServer = net.createServer({ allowHalfOpen: false }, (socket) => {
    const clientIp = socket.remoteAddress ?? "unknown";
    if (!acquireTcpIpSlot(clientIp)) { socket.destroy(); return; } // per-IP connection limit
    socket.on("close", () => releaseTcpIpSlot(clientIp));
    socket.setNoDelay(true); // disable Nagle for lower latency
    let buf = "";

    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      // Drop connection if incomplete buffer grows beyond one message cap —
      // indicates a misbehaving client sending a giant line to exhaust memory
      if (buf.length > MAX_MSG_BYTES) {
        socket.destroy();
        return;
      }
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() ?? "";
      const batch: { parsed: ParsedSyslog; sourceIp: string }[] = [];
      for (const line of lines) {
        if (!line.trim()) continue;
        if (line.length > MAX_MSG_BYTES) { syslogDropStats.oversizedMessages++; continue; }
        const parsed = parseSyslogMessage(line);
        if (parsed) batch.push({ parsed, sourceIp: clientIp });
      }
      if (batch.length > 0) enqueueSyslogBatch(batch);
    });

    socket.on("error", () => socket.destroy());
    socket.setTimeout(120_000, () => socket.destroy());
  });

  tcpServer.maxConnections = 10_000; // handle many concurrent device connections
  // reusePort: true lets all cluster workers bind the same TCP port (SO_REUSEPORT)
  (tcpServer as any).listen({ port: SYSLOG_PORT, host: "0.0.0.0", reusePort: true }, () => {
    sysLog.info(`[Syslog] TCP listener on port ${SYSLOG_PORT}`);
  });

  tcpServer.on("error", (err) => {
    sysLog.error(`[Syslog] TCP error: ${err.message}`);
  });
}

export function stopSyslogServer(): void {
  udpServer?.close();
  tcpServer?.close();
}
