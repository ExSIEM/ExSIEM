/**
 * The parts of a PAN-OS TRAFFIC record its parsed message must carry: the
 * destination port, the App-ID and the byte counters.
 *
 * A TRAFFIC record's substance is WHAT left and HOW MUCH. parsePaloAlto read
 * these into `fields` and never put them in the message, and detection rules
 * read the message — so a 6 GB upload to an unknown host and a Tor session on
 * 9001 rendered identically to a page load, and "Large Outbound Data Transfer"
 * and "Tor Exit Node Communication" could never fire on a Palo Alto firewall.
 * Each value is validated before it is written; a field that is not what its
 * position should hold is left out.
 *
 * `fields` is the record split on commas (PAN-OS 8.1+ TRAFFIC layout: 14 app,
 * 25 destination port, 32 bytes sent, 33 bytes received).
 */
export function panTrafficMessageParts(logType: string, fields: readonly string[]): string[] {
  if (logType !== "TRAFFIC" || fields.length < 34) return [];
  const at = (i: number) => fields[i]?.trim() ?? "";
  return [
    /^\d{1,5}$/.test(at(25)) ? `dport=${at(25)}` : "",
    /^[a-z0-9][a-z0-9._-]{0,63}$/i.test(at(14)) ? `app=${at(14)}` : "",
    /^\d+$/.test(at(32)) ? `bytes_sent=${at(32)}` : "",
    /^\d+$/.test(at(33)) ? `bytes_received=${at(33)}` : "",
  ].filter(Boolean);
}
