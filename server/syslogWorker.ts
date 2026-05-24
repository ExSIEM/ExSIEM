// Piscina worker: parse raw syslog lines off the main event loop.
// Receives: string[] of raw log lines
// Returns: array of parsed objects ready for enqueueSyslogBatch

import { parseLogLine } from './logParsers';

const SEVERITY_LEVEL: Record<number, string> = {
  0: "error", 1: "error", 2: "error", 3: "error",
  4: "warn",  5: "warn",
  6: "info",  7: "debug",
};

const FACILITY_CATEGORY: Record<number, string> = {
  0: "kernel",   1: "user",    2: "mail",     3: "system",
  4: "security", 5: "syslog",  6: "printer",  7: "news",
  8: "uucp",     9: "clock",  10: "security", 11: "ftp",
  16: "local0",  17: "local1", 18: "local2",  19: "local3",
  20: "local4",  21: "local5", 22: "local6",  23: "local7",
};

const rfc5424 = /^<(\d{1,3})>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s*(?:\[.*?\]\s*)?(.*)$/;
const rfc3164 = /^<(\d{1,3})>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:]+)(?:\[\d+\])?:\s*(.*)$/s;

function parseLine(raw: string) {
  const text = raw.trim();
  if (!text) return null;

  let m = text.match(rfc5424);
  if (m) {
    const pri = parseInt(m[1], 10);
    if (pri < 0 || pri > 191) return null;
    return {
      priority: pri, facility: Math.floor(pri / 8), severity: pri % 8,
      timestamp: isNaN(Date.parse(m[3])) ? new Date().toISOString() : new Date(m[3]).toISOString(),
      hostname: m[4] === "-" ? "unknown" : m[4],
      appName:  m[5] === "-" ? "unknown" : m[5],
      message: m[6], raw: text,
    };
  }

  m = text.match(rfc3164);
  if (m) {
    const pri = parseInt(m[1], 10);
    if (pri < 0 || pri > 191) return null;
    const now = new Date();
    let year = now.getFullYear();
    const parsedMonth = new Date(`${m[2]} ${year}`).getMonth();
    if (parsedMonth === 11 && now.getMonth() === 0) year -= 1;
    return {
      priority: pri, facility: Math.floor(pri / 8), severity: pri % 8,
      timestamp: new Date(`${m[2]} ${year}`).toISOString(),
      hostname: m[3], appName: m[4], message: m[5], raw: text,
    };
  }

  return {
    priority: 14, facility: 1, severity: 6,
    timestamp: new Date().toISOString(),
    hostname: "unknown", appName: "syslog",
    message: text, raw: text,
  };
}

export default function({ lines, sourceIp }: { lines: string[]; sourceIp: string }) {
  const results: any[] = [];
  for (const line of lines) {
    const parsed = parseLine(line);
    if (!parsed) continue;
    const level    = SEVERITY_LEVEL[parsed.severity] ?? "info";
    const category = FACILITY_CATEGORY[parsed.facility] ?? "syslog";
    results.push({ parsed, level, category, sourceIp });
  }
  return results;
}
