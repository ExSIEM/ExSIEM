/** ExSIEM — release regression test. */
/**
 * GHSA-27r3-jxmh-p828 (EXSIEM-109-004): a request body's zlib decoder must not be
 * left piped with no error listener after the body has been read.
 *
 * body-parser < 1.20.9 reads a `Content-Encoding: gzip|deflate` body through a
 * zlib decoder and, after the read, leaves that decoder piped from the request
 * with no `error` listener; a later decoder error then has nowhere to go and Node
 * raises it as an uncaught exception, which ends the process. It runs before
 * routing and authentication. The fix is body-parser 1.20.9; it was inside this
 * repository's seven-day release-age window until 2026-10-29T11:38:27Z, so for a
 * week the advisory was a recorded exception (security/advisory-exceptions.json)
 * and server/lib/bodyDecoderGuard.ts — the 1.20.9 fix applied from outside — was
 * its mitigation. Both lockfiles now pin >= 1.20.9 and the guard stays as defence
 * in depth, so this gate keeps proving it.
 *
 * This file checks the guard's MECHANICS against the express/body-parser actually
 * installed, by observing the decoder body-parser pipes the request into:
 *
 *   1. CONTROL — without the guard, on body-parser < 1.20.9, the decoder is left
 *      with zero `error` listeners after the read (the defect is present here,
 *      so the guarded assertions are measuring a change).
 *   2. GUARDED — the decoder keeps an `error` listener after the read, and the
 *      request's own `pipe` is restored. JSON, raw and text parsers; gzip and
 *      deflate. (2b) When the response ends while the request is still open — so
 *      Node has not auto-destroyed the decoder — the guard unpipes it, destroys
 *      it and resumes the request. A normally completed request cannot show
 *      that: its decoder is ended and destroyed with or without the guard.
 *   3. NO REGRESSION — compressed bodies still parse to the right value; a
 *      request with no Content-Encoding is not touched at all; a corrupt body
 *      is still the parser's 400.
 *   4. WIRED — server/index.ts registers the guard before every body parser.
 *
 * Run: npx tsx tests/compressed-body-decoders-are-detached-after-the-read.test.ts   (no database)
 */
import { EventEmitter } from "node:events";
import { readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { PassThrough } from "node:stream";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import express from "express";
import { guardBodyDecoders, isBodyDecoder } from "../server/lib/bodyDecoderGuard";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// The body-parser that matters is the one express.json() loads — resolved from
// express's own location, the way Node resolves it for the app. A hard-coded
// node_modules/body-parser exists under npm's flat layout but not under pnpm,
// which does not hoist a transitive dependency to the top level.
const requireFromExpress = createRequire(createRequire(import.meta.url).resolve("express"));
const bodyParserVersion: string = JSON.parse(readFileSync(requireFromExpress.resolve("body-parser/package.json"), "utf8")).version;
const [bpMaj, bpMin, bpPatch] = bodyParserVersion.split(".").map(Number);
const bodyParserIsPatched = bpMaj > 1 || (bpMaj === 1 && (bpMin > 20 || (bpMin === 20 && bpPatch >= 9)));

interface Observation { decoders: any[]; req: any; ownPipeDuringRequest: boolean; ownPipeAfter: boolean }

/** An app shaped like server/index.ts's parser stack, plus a recorder that sees what the request is piped into. */
function makeApp(guarded: boolean, seen: Observation[]) {
  const app = express();
  app.set("env", "test"); // the corrupt-body case below is expected; keep finalhandler's stack trace out of the log
  if (guarded) app.use(guardBodyDecoders);
  app.use((req, res, next) => {
    const obs: Observation = { decoders: [], req, ownPipeDuringRequest: Object.prototype.hasOwnProperty.call(req, "pipe"), ownPipeAfter: false };
    const inner = req.pipe;
    (req as any).pipe = function recordingPipe(this: any, dest: any, opts?: any) {
      if (isBodyDecoder(dest)) obs.decoders.push(dest);
      return inner.call(this, dest, opts);
    };
    // The guard's own release listener was registered first, so by the time
    // this runs (one turn later) it has already done its work.
    res.once("finish", () => setImmediate(() => { obs.ownPipeAfter = Object.prototype.hasOwnProperty.call(req, "pipe"); seen.push(obs); }));
    if (!guarded || !obs.ownPipeDuringRequest) {
      // Unguarded / not wrapped by the guard: drop the recorder's own property
      // at the end so ownPipeAfter reflects the guard, not the recorder.
      res.once("finish", () => { delete (req as any).pipe; });
    }
    next();
  });
  app.post("/json", express.json({ limit: "1mb" }), (req, res) => res.json({ body: req.body }));
  app.post("/raw", express.raw({ type: "application/octet-stream", limit: "1mb" }), (req, res) => res.json({ bytes: (req.body as Buffer).length }));
  app.post("/text", express.text({ type: "text/plain", limit: "1mb" }), (req, res) => res.json({ text: req.body }));
  return app;
}

function post(port: number, path: string, body: Buffer, headers: Record<string, string>): Promise<{ status: number; json: any }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path, method: "POST", headers: { ...headers, "content-length": String(body.length), connection: "close" } }, (res) => {
      let s = ""; res.setEncoding("utf8");
      res.on("data", (d) => (s += d));
      res.on("end", () => { let json: any = null; try { json = JSON.parse(s); } catch { /* non-JSON error page */ } resolve({ status: res.statusCode ?? 0, json }); });
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function withServer<T>(app: express.Express, fn: (port: number) => Promise<T>): Promise<T> {
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  try { return await fn((server.address() as AddressInfo).port); }
  finally { await new Promise((r) => server.close(r)); }
}
const settle = () => new Promise((r) => setTimeout(r, 50));
const pipedFrom = (req: any) => (req._readableState?.pipes ?? []) as unknown[];

const payload = { event: "login", user: "alice", n: 3 };
const cases: Array<{ name: string; path: string; type: string; encoding: "gzip" | "deflate"; raw: Buffer; expect: (j: any) => boolean }> = [
  { name: "JSON / gzip", path: "/json", type: "application/json", encoding: "gzip", raw: Buffer.from(JSON.stringify(payload)), expect: (j) => j?.body?.user === "alice" && j?.body?.n === 3 },
  { name: "JSON / deflate", path: "/json", type: "application/json", encoding: "deflate", raw: Buffer.from(JSON.stringify(payload)), expect: (j) => j?.body?.event === "login" },
  { name: "raw / gzip", path: "/raw", type: "application/octet-stream", encoding: "gzip", raw: Buffer.alloc(4096, 7), expect: (j) => j?.bytes === 4096 },
  { name: "text / deflate", path: "/text", type: "text/plain", encoding: "deflate", raw: Buffer.from("<34>Oct 11 22:14:15 host su: auth ok"), expect: (j) => j?.text === "<34>Oct 11 22:14:15 host su: auth ok" },
];
const encode = (enc: "gzip" | "deflate", b: Buffer) => (enc === "gzip" ? zlib.gzipSync(b) : zlib.deflateSync(b));

console.log(`\n(body-parser ${bodyParserVersion} in node_modules${bodyParserIsPatched ? " — already >= 1.20.9" : ""})`);

console.log("\n=== 1. control: without the guard, the decoder is left with no error listener ===");
{
  const seen: Observation[] = [];
  await withServer(makeApp(false, seen), async (port) => {
    const r = await post(port, "/json", zlib.gzipSync(Buffer.from(JSON.stringify(payload))), { "content-type": "application/json", "content-encoding": "gzip" });
    ok(r.status === 200, `unguarded control request parses (${r.status})`);
    await settle();
  });
  const d = seen[0]?.decoders[0];
  ok(!!d, "the recorder saw body-parser pipe the request into a zlib decoder");
  if (bodyParserIsPatched) {
    ok(d && d.listenerCount("error") >= 1,
      `body-parser ${bodyParserVersion} leaves the decoder with an error listener itself (upstream fix present — the guard is now defence in depth; the exception for GHSA-27r3-jxmh-p828 should be retired)`);
  } else {
    ok(d && d.listenerCount("error") === 0,
      `body-parser ${bodyParserVersion}, unguarded: the decoder is left with ${d?.listenerCount("error")} error listeners after the read — the defect the guard exists for`);
  }
}

console.log("\n=== 2. guarded: every decoder is listened to, detached and destroyed ===");
{
  const seen: Observation[] = [];
  await withServer(makeApp(true, seen), async (port) => {
    for (const c of cases) {
      const r = await post(port, c.path, encode(c.encoding, c.raw), { "content-type": c.type, "content-encoding": c.encoding });
      ok(r.status === 200 && c.expect(r.json), `${c.name}: parses to the value that was sent (${r.status} ${JSON.stringify(r.json)?.slice(0, 80)})`);
      await settle();
    }
  });
  ok(seen.length === cases.length, `observed ${seen.length} of ${cases.length} requests`);
  // Destroyed/unpiped are NOT asserted here: a decoder whose request completed
  // normally is ended and auto-destroyed by Node whether or not the guard acts,
  // so those checks could not fail (shown by removing the guard's destroy()).
  // Section 2b drives the case where they are the guard's doing.
  seen.forEach((o, i) => {
    const name = cases[i]?.name ?? `request ${i}`;
    ok(o.ownPipeDuringRequest, `${name}: the guard wrapped req.pipe while the request was in flight`);
    ok(o.decoders.length === 1, `${name}: exactly one decoder was created (${o.decoders.length})`);
    const d = o.decoders[0];
    ok(d && d.listenerCount("error") >= 1, `${name}: the decoder still has an error listener after the read (${d?.listenerCount("error")})`);
    ok(!o.ownPipeAfter, `${name}: the request's own pipe() is restored afterwards`);
  });
}

console.log("\n=== 2b. the response ends while the request is still open: the guard detaches, destroys and drains ===");
{
  // A request stream that has not ended (more body still to come — or a route
  // that answered before reading it all). Its decoder has not ended either, so
  // Node has not auto-destroyed it: anything below is the guard's own work.
  const req: any = new PassThrough();
  req.headers = { "content-encoding": "gzip" };
  const res: any = new EventEmitter();
  let nextCalled = false;
  guardBodyDecoders(req, res, () => { nextCalled = true; });
  ok(nextCalled && Object.prototype.hasOwnProperty.call(req, "pipe"), "the guard wrapped req.pipe and called next()");
  const decoder = zlib.createGunzip();
  req.pipe(decoder); // what body-parser's read does
  ok(decoder.listenerCount("error") >= 1, "the decoder has an error listener from the moment it is piped");
  const frame = zlib.gzipSync(Buffer.from(JSON.stringify(payload)));
  req.write(frame.subarray(0, Math.floor(frame.length / 2))); // half a body; the request is NOT ended
  await settle();
  ok(!decoder.destroyed && pipedFrom(req).includes(decoder), "before the response ends the decoder is live and piped (control)");
  res.emit("finish");
  await settle();
  ok(decoder.destroyed === true, "when the response finishes, the decoder is destroyed");
  ok(!pipedFrom(req).includes(decoder), "…unpiped from the request");
  ok(req.readableFlowing === true, "…and the request is resumed, so whatever is left of it drains instead of stalling the connection");
  ok(!Object.prototype.hasOwnProperty.call(req, "pipe"), "…and req.pipe is the prototype's again");
  res.emit("close"); // close follows finish; releasing twice must be harmless
  ok(decoder.destroyed && !Object.prototype.hasOwnProperty.call(req, "pipe"), "a second release (close after finish) changes nothing");
  req.end();
}

console.log("\n=== 3. no regression ===");
{
  const seen: Observation[] = [];
  await withServer(makeApp(true, seen), async (port) => {
    const plain = await post(port, "/json", Buffer.from(JSON.stringify(payload)), { "content-type": "application/json" });
    ok(plain.status === 200 && plain.json?.body?.user === "alice", "an uncompressed JSON body parses as before");
    await settle();
    ok(seen[0] && !seen[0].ownPipeDuringRequest, "…and a request with no Content-Encoding is not wrapped at all");
    const id = await post(port, "/json", Buffer.from(JSON.stringify(payload)), { "content-type": "application/json", "content-encoding": "identity" });
    ok(id.status === 200, "Content-Encoding: identity is treated as uncompressed");
    await settle();
    ok(seen[1] && !seen[1].ownPipeDuringRequest, "…and is not wrapped either");
    const corrupt = await post(port, "/json", Buffer.from("this is not gzip"), { "content-type": "application/json", "content-encoding": "gzip" });
    ok(corrupt.status === 400, `a body that does not decode is still body-parser's 400 (${corrupt.status})`);
    await settle();
  });
}

console.log("\n=== 4. wired before every body parser in server/index.ts ===");
{
  const src = readFileSync(join(ROOT, "server", "index.ts"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  const guardAt = src.indexOf("app.use(guardBodyDecoders)");
  ok(guardAt > 0, "server/index.ts registers app.use(guardBodyDecoders)");
  // Registrations only — an `import { hecRawBody }` line is not a parser running.
  const parsers = [...src.matchAll(/app\.use\([^\n]*(?:express\.(?:json|urlencoded|raw|text)\(|hecRawBody\b)|registerRoutes\(app\)/g)];
  const firstParser = parsers.length ? Math.min(...parsers.map((m) => m.index!)) : -1;
  ok(parsers.length >= 7, `found the parser registrations to compare against (${parsers.length})`);
  ok(guardAt > 0 && firstParser > guardAt,
    "…before the first body parser, the HEC raw capture and registerRoutes() (whose routes carry their own express.raw/json)");
  ok(/import\s*\{\s*guardBodyDecoders\s*\}\s*from\s*["']\.\/lib\/bodyDecoderGuard["']/.test(src), "…imported from server/lib/bodyDecoderGuard");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} compressed-body-decoders-are-detached-after-the-read: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
