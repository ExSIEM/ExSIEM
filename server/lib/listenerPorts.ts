/**
 * UDP listeners that were given the same port.
 *
 * Two UDP sockets on one port do not both receive: the kernel hands each
 * datagram to one of them, and which one depends on how they were bound. A
 * flow collector opened on the syslog port took every syslog line sent to it,
 * with no error on either side (docs/audits/SYSLOG_RESTART_INCIDENT_2026-12-28.md).
 * The collector asks here before it opens anything.
 *
 * tests/an-early-line-outlives-the-process-that-read-it.test.ts
 */

/** Flow listeners whose port is another listener's: they are not opened. Pure. */
export function flowPortClash(p: { netflow: number; ipfix: number; syslog: number; syslogEnabled: boolean }): Array<{ which: "netflow" | "ipfix"; label: string; port: number; with: string; env: string }> {
  const out: ReturnType<typeof flowPortClash> = [];
  if (p.syslogEnabled && p.netflow === p.syslog) out.push({ which: "netflow", label: "NetFlow v5/v9", port: p.netflow, with: "the syslog port (SYSLOG_PORT)", env: "NETFLOW_PORT" });
  if (p.syslogEnabled && p.ipfix === p.syslog) out.push({ which: "ipfix", label: "IPFIX/v10", port: p.ipfix, with: "the syslog port (SYSLOG_PORT)", env: "IPFIX_PORT" });
  if (p.ipfix === p.netflow && !out.some((c) => c.which === "ipfix")) out.push({ which: "ipfix", label: "IPFIX/v10", port: p.ipfix, with: "the NetFlow port (NETFLOW_PORT)", env: "IPFIX_PORT" });
  return out;
}

