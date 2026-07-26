#!/usr/bin/env node
/**
 * Minimal S3-compatible object server for dev/CI/benchmarks.
 *
 * ExSIEM's MinIO/S3 backend speaks path-style `{endpoint}/{bucket}/{key}` with
 * hand-rolled SigV4 headers over plain HTTP(S) (server/logStorageService.ts).
 * This shim implements exactly that surface — PUT stores, GET serves, DELETE
 * removes, HEAD stats — so the REAL client code path (SigV4 signing, guardedFetch
 * SSRF pinning, path-style bucket semantics, network round-trip) runs end-to-end
 * in environments where a MinIO binary can't be installed.
 *
 * NOT a production object store: no auth validation (signatures are accepted and
 * ignored), no multipart, no listing, no TLS. Objects land as plain files under
 * --data. Intended for `tools/bench-cross-tier.ts` and local integration tests.
 *
 * Usage: node tools/s3-shim.mjs [--port 9410] [--data /tmp/exsiem-s3]
 */
import http from "http";
import { mkdirSync, createReadStream, createWriteStream, statSync, unlinkSync, renameSync } from "fs";
import { dirname, join, normalize, sep } from "path";

const args = process.argv.slice(2);
const flag = (name, def) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : def;
};
const PORT = parseInt(flag("port", "9410"), 10);
const DATA = flag("data", "/tmp/exsiem-s3");
mkdirSync(DATA, { recursive: true });

// Resolve `/bucket/key...` to a path under DATA, refusing traversal.
function objectPath(url) {
  const clean = decodeURIComponent(url.split("?")[0]);
  const p = normalize(join(DATA, clean));
  if (!p.startsWith(DATA + sep)) return null;
  return p;
}

const server = http.createServer((req, res) => {
  const p = objectPath(req.url ?? "/");
  if (!p) { res.writeHead(400); res.end("bad key"); return; }

  if (req.method === "PUT") {
    mkdirSync(dirname(p), { recursive: true });
    // tmp+rename so a concurrent GET never sees a half-written object.
    const tmp = `${p}.tmp-${process.pid}-${Date.now()}`;
    const out = createWriteStream(tmp);
    req.pipe(out);
    out.on("finish", () => {
      try { renameSync(tmp, p); res.writeHead(200, { ETag: '"shim"' }); res.end(); }
      catch (e) { res.writeHead(500); res.end(String(e)); }
    });
    out.on("error", (e) => { res.writeHead(500); res.end(String(e)); });
    return;
  }

  if (req.method === "GET" || req.method === "HEAD") {
    let st;
    try { st = statSync(p); } catch { res.writeHead(404); res.end("NoSuchKey"); return; }
    res.writeHead(200, { "Content-Length": String(st.size), "Content-Type": "application/octet-stream" });
    if (req.method === "HEAD") { res.end(); return; }
    createReadStream(p).pipe(res);
    return;
  }

  if (req.method === "DELETE") {
    try { unlinkSync(p); } catch { /* already gone — S3 delete is idempotent */ }
    res.writeHead(204); res.end();
    return;
  }

  res.writeHead(405); res.end();
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`s3-shim listening on http://127.0.0.1:${PORT}  data=${DATA}`);
});
