/**
 * Auth-daemon lines that arrive without the BSD syslog header parseAuthLog
 * anchors on.
 *
 * parseAuthLog reads `Oct 28 02:29:11 web01 sshd[123]: Failed password …`. The
 * same sentence reaches ExSIEM in other clothes: inside an RFC 5424 or
 * ISO-stamped envelope (the two callers that were already here), and with no
 * header at all — journald exporters, Fluent Bit, Vector and most JSON shippers
 * put the timestamp and host in their own fields and send only
 * `sshd[123]: Failed password for root from 203.0.113.9 port 4022 ssh2`, or
 * just the sentence. Unrecognised, such a line kept its address and lost its
 * user, its action and its outcome, and every rule that counts failed logins
 * read it as nothing in particular.
 */
import { type NormalizedLog } from "./common";
import { parseAuthLog, AUTH_PROGRAM_RE } from "./pack01-cef";

const BSD_MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/**
 * If `inner` is `app[pid]: body` from an auth daemon, rebuild the BSD-stamped
 * line parseAuthLog anchors on, parse it, and re-stamp with the envelope's ISO
 * timestamp. Returns null when the program is not an auth daemon or the auth
 * parser declines, so the caller continues with its own dispatch.
 */
export function authHandoff(inner: string, host: string, isoTs: string, rawLine: string, parserUsed: string): NormalizedLog | null {
  const m = inner.match(/^(\S+?)(?:\[(\d+)\])?:\s+(.*)$/);
  if (!m || !AUTH_PROGRAM_RE.test(m[1])) return null;
  const when = new Date(isoTs);
  const tsValid = !isNaN(when.getTime());
  const d = tsValid ? when : new Date();
  const stamp = `${BSD_MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")} ` +
    `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}:${String(d.getUTCSeconds()).padStart(2, "0")}`;
  const auth = parseAuthLog(`${stamp} ${host || "-"} ${m[1]}${m[2] ? `[${m[2]}]` : ""}: ${m[3]}`);
  if (!auth) return null;
  return {
    ...auth,
    timestamp: tsValid ? when : auth.timestamp,
    source: m[1],
    hostname: host && host !== "-" ? host : undefined,
    application: m[1],
    rawLine,
    parserUsed,
  };
}

/**
 * sshd's own sentences, for a shipper that strips even the program name. Kept
 * to the forms that state an outcome and name the peer, so an ordinary line
 * that merely begins with "Accepted" or "Failed" is not taken for sshd.
 */
const SSHD_SENTENCE = /^(?:(?:Failed|Accepted) (?:password|publickey|keyboard-interactive(?:\/pam)?|gssapi-with-mic|hostbased|none) for (?:invalid user )?\S+ from \S+ port \d+|Invalid user \S* ?from \S+(?: port \d+)?|Connection closed by (?:authenticating|invalid) user \S+ \S+ port \d+|Disconnected from (?:authenticating|invalid) user \S+ \S+ port \d+|maximum authentication attempts exceeded for (?:invalid user )?\S+ from \S+ port \d+)/;

/**
 * The `app[pid]: body` form of a header-less auth line, or null when the line
 * is not one. `sshd[123]: …`, `sudo: …`, `su: …` come back unchanged; a bare
 * sshd sentence comes back as `sshd: <sentence>`.
 */
export function bareAuthLine(line: string): string | null {
  const m = line.match(/^(\S+?)(?:\[\d+\])?:\s+\S/);
  if (m) return AUTH_PROGRAM_RE.test(m[1]) ? line : null;
  return SSHD_SENTENCE.test(line) ? `sshd: ${line}` : null;
}
