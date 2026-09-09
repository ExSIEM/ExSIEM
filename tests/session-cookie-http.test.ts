// Focused probe: over plain HTTP with NODE_ENV=production, the real getSession()
// middleware must still emit Set-Cookie (the Quick Start regression). Boots a tiny
// express app mounting ONLY the session middleware + a login/me pair.
import express from "express";
import { getSessionStore, getSession } from "../server/auth";
import http from "http";

// Assigned once the server is listening. An ephemeral port (listen(0)) rather
// than a hard-coded one, so two copies of the suite cannot collide.
let PORT = 0;

async function req(method: string, path: string, cookie?: string, body?: any): Promise<{ code: number; setCookie?: string; body: string }> {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : undefined;
    const r = http.request({ host: "127.0.0.1", port: PORT, method, path, headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}), ...(data ? { "content-length": Buffer.byteLength(data) } : {}) } }, (res) => {
      let b = ""; res.on("data", (c) => (b += c)); res.on("end", () => resolve({ code: res.statusCode || 0, setCookie: (res.headers["set-cookie"] || [])[0], body: b }));
    });
    r.on("error", reject); if (data) r.write(data); r.end();
  });
}

async function main() {
  await getSessionStore();
  const app = express();
  app.set("trust proxy", 1);
  app.use(express.json());
  app.use(getSession());
  app.post("/login", (rq: any, rs) => rq.session.regenerate(() => { rq.session.uid = "u1"; rq.session.save(() => rs.json({ ok: true })); }));
  app.get("/me", (rq: any, rs) => (rq.session.uid ? rs.json({ uid: rq.session.uid }) : rs.status(401).json({ e: "no" })));
  const srv = http.createServer(app).listen(0, "127.0.0.1");
  await new Promise<void>((r) => srv.once("listening", () => r()));
  PORT = (srv.address() as any).port;
  await new Promise((r) => setTimeout(r, 300));

  let pass = 0, fail = 0;
  const ok = (c: boolean, m: string) => { if (c) { pass++; console.log("  PASS " + m); } else { fail++; console.log("  FAIL " + m); } };

  const login = await req("POST", "/login", undefined, { email: "a" });
  ok(login.code === 200, "POST /login returns 200 over plain HTTP");
  ok(!!login.setCookie, `login response INCLUDES Set-Cookie over HTTP (got: ${login.setCookie ? login.setCookie.split(";")[0] : "NONE"})`);
  ok(!!login.setCookie && !/;\s*Secure/i.test(login.setCookie), "the HTTP cookie is NOT marked Secure (client keeps it) — 'auto' behavior");

  const cookie = login.setCookie ? login.setCookie.split(";")[0] : "";
  const me = await req("GET", "/me", cookie);
  ok(me.code === 200, "authenticated GET /me with the cookie returns 200 (session round-trips — no 401 loop)");

  srv.close();
  console.log(`\nsession-cookie-http: ${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
