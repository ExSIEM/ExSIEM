/**
 * What a syslog envelope contributes to a vendor result, and the vendors whose
 * line has to be read before the generic syslog readers get to it.
 *
 * Its own module because server/logParsers.ts is under a size ratchet, and
 * because these three things are one subject: the envelope names the sender
 * and the time, the body names everything else, and a few products write a
 * line the generic readers take apart wrongly.
 *
 * #StumpIndustriesLLC;)
 */
import { type NormalizedLog, _parseRfc3164Utc } from "./common";
import { parseCheckPoint } from "./pack02-sonicwall";
import { parseFTP } from "./pack03-apache-tomcat";

/**
 * The sender named in a syslog envelope, for a vendor result that names none.
 *
 * The envelope is stripped before a vendor parser sees the body, and only its
 * timestamp was carried back — so a record whose body does not repeat the
 * device's name (an iLO login failure, an APIC fault) came out with no host at
 * all, though the line began with it. Never overrides a host the vendor parser
 * found: that one was read from the event itself.
 */
export function _withEnvelopeHost(specific: NormalizedLog, envHost: unknown): NormalizedLog {
  if (specific.hostname || typeof envHost !== "string") return specific;
  const h = envHost.trim();
  if (!h || h === "-" || h.length > 255 || /\s/.test(h)) return specific;
  return { ...specific, hostname: h };
}

export function _preferEnvelopeTs(specific: NormalizedLog, envTs: Date | string | undefined | null): NormalizedLog {
  if (envTs == null) return specific;
  const t = specific.timestamp instanceof Date ? specific.timestamp.getTime() : Date.parse(String(specific.timestamp));
  if (Number.isFinite(t) && Math.abs(t - Date.now()) < 2_000) {
    const e = envTs instanceof Date ? envTs : new Date(envTs);
    // A 3164 envelope time is YEARLESS and year-inferred; months from now it
    // is as likely a wrong-year guess as a real event time (an inner body can
    // carry its own explicit date the inner parser simply didn't read).
    // Substitute only when the envelope time is plausibly a live stream's.
    if (!isNaN(e.getTime()) && Math.abs(e.getTime() - Date.now()) < 45 * 24 * 3600_000) {
      return { ...specific, timestamp: e };
    }
  }
  return specific;
}

/**
 * Vendor lines the generic syslog readers would misread. Returns the parser
 * that claimed the line (the dispatcher memoises on it) and its result.
 *
 * Check Point Log Exporter, default "syslog" target: its field list sits where
 * RFC 5424 puts STRUCTURED-DATA but is not valid structured data
 * (`[action:"Drop"; src:"…"; ]`), so the 5424 reader keeps the whole line as
 * its message and there is no inner body to hand to the vendor chain.
 *
 * ProFTPD: `proftpd[pid]: <server addr> (<client>[<client addr>]) - …` puts the
 * SERVER's address first, and the auth-daemon hand-off takes the first address
 * on the line as the source — every failed login was attributed to the FTP
 * server itself. Its own parser reads the bracketed client.
 */
export function _vendorBeforeSyslog(trimmed: string, line: string): { fn: (l: string) => NormalizedLog | null; parsed: NormalizedLog } | null {
  if (trimmed.charCodeAt(0) !== 60 /* < */) return null;
  if (/^<\d{1,3}>\d\s/.test(trimmed) && /\sCheckPoint\s+\d+\s+-\s+\[\w+:"/.test(trimmed)) {
    const parsed = parseCheckPoint(trimmed);
    if (parsed) return { fn: parseCheckPoint, parsed };
  }
  if (/^<\d{1,3}>\w{3}\s/.test(trimmed) && /\bproftpd(?:\[\d+\])?:\s+\S+\s+\([^\[\s]*\[/.test(trimmed)) {
    const parsed = parseFTP(trimmed);
    if (parsed) {
      const envTs = _parseRfc3164Utc(trimmed.replace(/^<\d{1,3}>/, ""));
      return { fn: parseFTP, parsed: { ..._preferEnvelopeTs(parsed, envTs), rawLine: line } };
    }
  }
  return null;
}
