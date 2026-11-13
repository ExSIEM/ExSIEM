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
import { parseCheckPoint, readMimecastPipeRecord } from "./pack02-sonicwall";
import { parseJuniper, parseMcAfeeTrellix } from "./pack01-cef";
import { readCharonRecord, readMicrosoftNpsIasRecord, readCitrixAdcCommandRecord, readF5AccessRecord, readCiscoXrNxosRecord, readInfobloxAuditRecord, readJunosSshdRecord, readTacPlusRecord, readMikrotikAccountRecord, readSynologyDsmRecord, readTeamCityAuditRecord } from "./vendorForms2";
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
 * Juniper structured-data and ePO XML: see the notes at each test below.
 *
 * ProFTPD: `proftpd[pid]: <server addr> (<client>[<client addr>]) - …` puts the
 * SERVER's address first, and the auth-daemon hand-off takes the first address
 * on the line as the source — every failed login was attributed to the FTP
 * server itself. Its own parser reads the bracketed client.
 */
export function _vendorBeforeSyslog(trimmed: string, line: string): { fn: (l: string) => NormalizedLog | null; parsed: NormalizedLog } | null {
  // Appliance access and audit records that no vendor reader took (see vendorForms2).
  if (trimmed.includes(" CMD_EXECUTED ")) {
    const parsed = readCitrixAdcCommandRecord(trimmed);
    if (parsed) return { fn: readCitrixAdcCommandRecord, parsed };
  }
  if (trimmed.includes("pam_audit: User=") || trimmed.includes(" apmd[")) {
    const parsed = readF5AccessRecord(trimmed);
    if (parsed) return { fn: readF5AccessRecord, parsed };
  }
  if (trimmed.includes("/CPU") || trimmed.includes("%AUTHPRIV-") || trimmed.includes("%VSHD-") || trimmed.includes("%AAA-6-AAA_ACCOUNTING_MESSAGE")) {
    const parsed = readCiscoXrNxosRecord(trimmed);
    if (parsed) return { fn: readCiscoXrNxosRecord, parsed };
  }
  if (trimmed.includes(" httpd") && trimmed.includes("]: ")) {
    const parsed = readInfobloxAuditRecord(trimmed);
    if (parsed) return { fn: readInfobloxAuditRecord, parsed };
  }
  if (trimmed.includes("tac_plus") && trimmed.includes("login failure:")) {
    const parsed = readTacPlusRecord(trimmed);
    if (parsed) return { fn: readTacPlusRecord, parsed };
  }
  if (trimmed.includes("SSHD_LOGIN_FAILED:")) {
    const parsed = readJunosSshdRecord(trimmed);
    if (parsed) return { fn: readJunosSshdRecord, parsed };
  }
  // Microsoft NPS (IAS format) and TeamCity's audit trail: neither is syslog.
  if (trimmed.charCodeAt(0) === 34 /* " */ && trimmed.includes('","IAS",')) {
    const parsed = readMicrosoftNpsIasRecord(trimmed);
    if (parsed) return { fn: readMicrosoftNpsIasRecord, parsed };
  }
  if (trimmed.charCodeAt(0) === 91 /* [ */ && trimmed.includes("ACTIVITIES.AUDIT - ")) {
    const parsed = readTeamCityAuditRecord(trimmed);
    if (parsed) return { fn: readTeamCityAuditRecord, parsed };
  }
  // strongSwan's charon and RouterOS account lines: the body alone no longer
  // names the product once the syslog header is stripped.
  if (trimmed.includes(" charon") && trimmed.includes("]: ")) {
    const parsed = readCharonRecord(trimmed);
    if (parsed) return { fn: readCharonRecord, parsed };
  }
  if (trimmed.includes(" system,") && (trimmed.includes(" login failure for user ") || trimmed.includes(" logged "))) {
    const parsed = readMikrotikAccountRecord(trimmed);
    if (parsed) return { fn: readMikrotikAccountRecord, parsed };
  }
  // Synology DSM connection and file-service logs.
  if (trimmed.includes(" Connection: User [") || trimmed.includes(" WinFileService Event: ")) {
    const parsed = readSynologyDsmRecord(trimmed);
    if (parsed) return { fn: readSynologyDsmRecord, parsed };
  }
  // Mimecast SIEM log files: "|"-separated key=value, not a syslog line at all.
  if (trimmed.charCodeAt(0) === 100 /* d */ && trimmed.startsWith("datetime=")) {
    const parsed = readMimecastPipeRecord(trimmed);
    return parsed ? { fn: readMimecastPipeRecord, parsed } : null;
  }
  if (trimmed.charCodeAt(0) !== 60 /* < */) return null;
  if (/^<\d{1,3}>\d\s/.test(trimmed) && /\sCheckPoint\s+\d+\s+-\s+\[\w+:"/.test(trimmed)) {
    const parsed = parseCheckPoint(trimmed);
    if (parsed) return { fn: parseCheckPoint, parsed };
  }
  // Juniper structured-data syslog: every value is in the STRUCTURED-DATA
  // element and MSG is empty, so there is no inner body for the vendor chain.
  if (/^<\d{1,3}>1\s/.test(trimmed) && /\sRT_[A-Z]+\s+-\s+\w+\s+\[junos@/.test(trimmed)) {
    const parsed = parseJuniper(trimmed);
    if (parsed) return { fn: parseJuniper, parsed };
  }
  // ePO forwards its events as an XML document after the syslog header. The
  // document has an <EventID> element, which the Windows event reader took for
  // a Windows event id and filed an antivirus detection as "Windows Event 1027".
  if (trimmed.includes("<EPOEvent>")) {
    const parsed = parseMcAfeeTrellix(trimmed);
    if (parsed) return { fn: parseMcAfeeTrellix, parsed };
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
