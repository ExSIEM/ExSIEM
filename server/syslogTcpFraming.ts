/**
 * RFC 6587 framing for one syslog TCP connection.
 *
 * Two framings exist on the wire and a sender uses ONE per connection
 * (RFC 6587 §3.4):
 *
 *   non-transparent   `<PRI>…\n<PRI>…\n`          (LF-terminated)
 *   octet-counting    `123 <PRI>…124 <PRI>…`      (MSG-LEN SP SYSLOG-MSG)
 *
 * The listener understood only the first. syslog-ng's `syslog()` driver,
 * rsyslog with `TCP_Framing="octet-counted"` and PAN-OS "IETF over TCP" send
 * the second with no newline anywhere, so their frames piled up in the line
 * buffer until it reached its cap and the connection was destroyed — every
 * record on it lost, and the sender reconnecting to do the same again.
 *
 * Which framing is in use is decided from the first bytes of the connection:
 * digits, a space, then `<` is octet-counting; anything else keeps the newline
 * framing, which is handled exactly as before (`splitCompleteLines`). A frame
 * is counted in OCTETS, so octet-counted bytes are framed as bytes and decoded
 * per frame — a multibyte character can never straddle a frame boundary.
 *
 * Bounded like the newline path: nothing but the frame in progress is held, and
 * a frame longer than `maxMsgBytes` is skipped by its count without being
 * buffered (reported as oversized) — the count says where the next one starts,
 * so one huge record does not cost the rest of the connection. A malformed
 * header (a sender that broke framing mid-stream) is reported and the rest of
 * the connection is read as newline-framed, which is what it then most likely
 * is.
 */
import { StringDecoder } from "node:string_decoder";

export type TcpFraming = "unknown" | "lf" | "octet";

export interface FramerOutput {
  /** Complete records, as text (not yet trimmed or size-checked for LF framing). */
  lines: string[];
  /** Octet-counted frames longer than the limit, skipped by their count. */
  oversized: number;
  /** The newline-framed partial line outgrew the buffer cap: close the connection. */
  overflow: boolean;
  /** Octet framing broke mid-stream; the rest is being read as newline-framed. */
  framingError: boolean;
}

const MAX_HEADER_DIGITS = 10;

export class SyslogTcpFramer {
  framing: TcpFraming = "unknown";
  private sniff: Buffer = Buffer.alloc(0);
  // newline framing
  private decoder = new StringDecoder("utf8");
  private partial = "";
  // octet framing
  private lenDigits = 0;
  private len = 0;
  private inBody = false;
  private skipping = false;
  private bodyParts: Buffer[] = [];
  private bodyGot = 0;

  constructor(private readonly maxMsgBytes: number, private readonly maxBufBytes: number) {}

  push(chunk: Buffer): FramerOutput {
    const out: FramerOutput = { lines: [], oversized: 0, overflow: false, framingError: false };
    if (this.framing === "unknown") {
      const all = this.sniff.length ? Buffer.concat([this.sniff, chunk]) : chunk;
      const decided = sniffFraming(all);
      if (decided === undefined) { this.sniff = Buffer.from(all); return out; }
      this.framing = decided;
      this.sniff = Buffer.alloc(0);
      chunk = all;
    }
    if (this.framing === "lf") this.pushLf(chunk, out);
    else this.pushOctet(chunk, out);
    return out;
  }

  private pushLf(chunk: Buffer, out: FramerOutput): void {
    const decoded = this.decoder.write(chunk);
    if (this.partial.length + decoded.length > this.maxBufBytes) { out.overflow = true; return; }
    const { lines, rest } = splitCompleteLines(this.partial, decoded);
    this.partial = rest;
    for (const l of lines) out.lines.push(l);
  }

  private pushOctet(chunk: Buffer, out: FramerOutput): void {
    let i = 0;
    while (i < chunk.length) {
      if (this.inBody) {
        const take = Math.min(this.len - this.bodyGot, chunk.length - i);
        if (!this.skipping) this.bodyParts.push(chunk.subarray(i, i + take));
        this.bodyGot += take;
        i += take;
        if (this.bodyGot === this.len) {
          if (!this.skipping) {
            let text = Buffer.concat(this.bodyParts, this.len).toString("utf8");
            // Some senders count a trailing LF into the frame.
            if (text.endsWith("\n")) text = text.slice(0, text.endsWith("\r\n") ? -2 : -1);
            out.lines.push(text);
          }
          this.inBody = false; this.skipping = false; this.bodyParts = []; this.bodyGot = 0;
          this.len = 0; this.lenDigits = 0;
        }
        continue;
      }
      const c = chunk[i];
      if (c >= 0x30 && c <= 0x39 && this.lenDigits < MAX_HEADER_DIGITS && !(c === 0x30 && this.lenDigits === 0)) {
        this.len = this.len * 10 + (c - 0x30);
        this.lenDigits++;
        i++;
        continue;
      }
      if (this.lenDigits === 0 && (c === 0x0a || c === 0x0d || c === 0x20)) { i++; continue; }  // LF between frames
      if (this.lenDigits > 0 && c === 0x20) {
        i++;
        this.inBody = true;
        this.bodyGot = 0;
        if (this.len > this.maxMsgBytes) { this.skipping = true; out.oversized++; }
        continue;
      }
      // Not a header: the sender stopped octet-counting. Read the rest of the
      // connection as newline-framed rather than discarding it.
      out.framingError = true;
      this.framing = "lf";
      this.len = 0; this.lenDigits = 0;
      this.pushLf(chunk.subarray(i), out);
      return;
    }
  }
}

/**
 * `octet` when the connection opens with `MSG-LEN SP <`, `lf` when it cannot,
 * undefined while the bytes seen so far are a prefix of a header.
 */
export function sniffFraming(b: Buffer): TcpFraming | undefined {
  let i = 0;
  while (i < b.length && i < MAX_HEADER_DIGITS && b[i] >= 0x30 && b[i] <= 0x39) i++;
  if (i === 0) return b.length ? "lf" : undefined;
  if (b[0] === 0x30) return "lf";                      // MSG-LEN is NONZERO-DIGIT *DIGIT
  if (i === b.length) return i < MAX_HEADER_DIGITS ? undefined : "lf";
  if (b[i] !== 0x20) return "lf";
  if (i + 1 === b.length) return undefined;
  return b[i + 1] === 0x3c /* < */ ? "octet" : "lf";
}

/**
 * Split the complete lines out of a TCP stream buffer, scanning ONLY the bytes
 * that arrived in this chunk.
 *
 * `retained` is the partial line left over from the previous call — by
 * construction it contains no newline — so the search for the next terminator
 * starts at its end rather than at offset 0. Cost is proportional to the new
 * bytes, not to everything buffered so far, which is what keeps a client that
 * dribbles one long line in tiny segments from turning the listener into an
 * O(n²) CPU sink on the main event loop.
 */
export function splitCompleteLines(retained: string, incoming: string): { lines: string[]; rest: string } {
  const lines: string[] = [];
  let nl = incoming.indexOf("\n");
  // No terminator in this chunk: append and return. The concatenation is a V8
  // rope (no copy, no scan); nothing here ever walks `retained`.
  if (nl === -1) return { lines, rest: retained + incoming };
  let start = 0;
  let prefix = retained;
  while (nl !== -1) {
    let line = prefix + incoming.slice(start, nl);
    if (line.length > 0 && line.charCodeAt(line.length - 1) === 13 /* \r */) line = line.slice(0, -1);
    lines.push(line);
    prefix = "";
    start = nl + 1;
    nl = incoming.indexOf("\n", start);
  }
  return { lines, rest: incoming.slice(start) };
}
