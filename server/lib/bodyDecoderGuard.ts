/**
 * A compressed request body cannot crash the process (GHSA-27r3-jxmh-p828).
 *
 * THE DEFECT. body-parser < 1.20.9 handles `Content-Encoding: gzip|deflate` by
 * piping the request into a zlib decoder and reading the body from it. After the
 * read it removes its own listeners and leaves the decoder PIPED, with no
 * `error` listener, so a decoder error that arrives after the read has nowhere to
 * go: Node raises it as an uncaught exception and the process exits. The advisory
 * rates it high because parsing runs before routing and before authentication.
 * Every parser here is affected: the global JSON/urlencoded/text parsers, the
 * 10/16 MB ingest prefixes, SCIM, the HEC raw capture and the route-level
 * express.raw() on Fluent Bit and OTLP.
 *
 * THE UPGRADE. 1.20.9 is the fix and express 4.22's `~1.20.5` admits it. It was
 * published 2026-10-22T11:38:27Z, inside this repository's seven-day release-age
 * window (pnpm-workspace.yaml `minimumReleaseAge`), so for a week the advisory
 * was a recorded exception (security/advisory-exceptions.json) and THIS was the
 * mitigation that record pointed at. Both lockfiles pin >= 1.20.9 since
 * 2026-10-29, the day the window admitted it; the exception is retired and the
 * guard stays as defence in depth against a lockfile regenerated back onto an
 * older body-parser.
 *
 * WHY NOT `inflate: false`. That is upstream's suggested workaround, and it would
 * refuse every compressed body with a 415 — including OTLP exporters, Fluent Bit
 * `compress gzip` and HEC clients, which compress by default. Turning a crash into
 * dropped telemetry is not a mitigation for a SIEM.
 *
 * WHAT THIS DOES. It is the 1.20.9 fix, applied from outside: while a request
 * that declares a content-encoding is in flight, every zlib decoder the request
 * is piped into gets a no-op `error` listener at pipe time (so a late decoder
 * error has a listener and cannot become an uncaught exception), and when the
 * response ends the decoder is unpiped and destroyed and the request drained
 * (`req.resume()`), exactly as 1.20.9 does after its read. During the read
 * body-parser's own `error` listener still runs, so a corrupt body is still a
 * 400 — the extra listener only changes what happens when nobody else is
 * listening. A request without a content-encoding is not touched at all.
 *
 * It is harmless on a patched body-parser (1.20.9 already detached the decoder;
 * the unpipe/destroy here are then no-ops), so it does not have to be removed in
 * lock-step with the upgrade. Gate: tests/compressed-body-decoders-are-detached-after-the-read.test.ts
 */
import type { NextFunction, Request, Response } from "express";
import zlib from "node:zlib";

// Every decoder class Node's zlib can hand a body parser. body-parser 1.x only
// creates Gunzip/Inflate; 2.x adds BrotliDecompress. Listing all of them costs
// nothing and does not depend on which parser version is installed. Node exports
// the classes at runtime; @types/node 20 declares them as interfaces only, hence
// the lookup by name.
type StreamClass = abstract new (...args: any[]) => unknown;
const zlibExports = zlib as unknown as Record<string, StreamClass | undefined>;
const DECODER_CLASSES: StreamClass[] = ["Gunzip", "Inflate", "Unzip", "InflateRaw", "BrotliDecompress"]
  .map((name) => zlibExports[name])
  .filter((C): C is StreamClass => typeof C === "function");
// A guard that recognises nothing would pass every request through unguarded
// and look installed. The two body-parser 1.x creates must be found, or boot fails.
if (!DECODER_CLASSES.includes(zlibExports.Gunzip!) || !DECODER_CLASSES.includes(zlibExports.Inflate!)) {
  throw new Error("bodyDecoderGuard: node:zlib does not export Gunzip/Inflate — the GHSA-27r3-jxmh-p828 guard cannot recognise a body decoder");
}

/** True for a zlib decompression stream, the only kind of pipe target this guard adopts. */
export function isBodyDecoder(stream: unknown): stream is NodeJS.ReadWriteStream & { destroy(): void } {
  return DECODER_CLASSES.some((C) => stream instanceof C);
}

const swallowLateDecoderError = (): void => { /* see the header: the read already finished or was refused */ };

export function guardBodyDecoders(req: Request, res: Response, next: NextFunction): void {
  const encoding = req.headers["content-encoding"];
  if (!encoding || encoding.trim().toLowerCase() === "identity") return next();

  const decoders: Array<NodeJS.ReadWriteStream & { destroy(): void }> = [];
  const pipe = req.pipe;
  // An own property shadows IncomingMessage.prototype.pipe for this request only.
  (req as any).pipe = function guardedPipe(this: Request, dest: any, options?: any) {
    if (isBodyDecoder(dest)) {
      dest.on("error", swallowLateDecoderError);
      decoders.push(dest);
    }
    return pipe.call(this, dest, options);
  };

  let released = false;
  const release = (): void => {
    if (released) return;
    released = true;
    delete (req as any).pipe;
    for (const decoder of decoders) {
      req.unpipe(decoder as unknown as NodeJS.WritableStream);
      decoder.destroy();
    }
    // Drain whatever followed the compressed frame so the request can finish
    // and a keep-alive connection is not left holding unread bytes.
    if (decoders.length) req.resume();
  };
  res.once("finish", release);
  res.once("close", release);
  next();
}
