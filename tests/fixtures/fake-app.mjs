/**
 * fake-app — a tiny server that reproduces every rendering outcome
 * tools/page-crash-scan.mjs has to tell apart, so the scanner can be tested
 * without a database, a build, or the real UI.
 *
 * Each route is one failure mode, modelled on what the real pages do:
 *   /good              content on first paint
 *   /slow              spinner, then content 2 s later          (must PASS)
 *   /stalled           `animate-spin` that never resolves       (must STALL)
 *   /skeleton-forever  `animate-shimmer` that never resolves    (must STALL)
 *                      — this repo's Skeleton class, which a generic
 *                        animate-pulse selector would miss entirely
 *   /thin              settles instantly with almost no content (must be THIN)
 *   /blank             empty body                               (must CRASH)
 *   /boom              throws after paint                       (must CRASH)
 *   /never             never sends a response                   (must NAV-fail)
 *   /filler-1..8       ordinary pages, so the run has a median to compare against
 *
 * Usage: startFakeApp() from a test, or `node tests/fixtures/fake-app.mjs 5599`
 * to poke at it by hand.
 *
 * #StumpIndustriesLLC;)
 */
import http from "node:http";

const shell = (body) => `<!doctype html><html><body>
<nav>Dashboard Offenses Alerts Cases Hunting Logs Sources IOCs Intel Coverage UEBA Flow Metrics Rules Playbooks Agents Users Roles Keys Tenants Settings</nav>
${body}</body></html>`;

const filler = (n) => "<p>" + "Detection rule row with a description and some fields. ".repeat(40) + n + "</p>";

export const PAGES = {
  "/": shell("<p>home</p>"),
  "/good": shell(filler("good")),
  "/slow": shell(`<div id="s" class="animate-spin">loading</div>
     <script>setTimeout(()=>{document.getElementById('s').remove();
       document.body.insertAdjacentHTML('beforeend', ${JSON.stringify(filler("slow"))});}, 2000)</script>`),
  "/stalled": shell(`<div class="animate-spin">Building endpoint-agent coverage map…</div>`),
  "/skeleton-forever": shell(`<div class="animate-shimmer">&nbsp;</div><div class="animate-shimmer">&nbsp;</div>`),
  "/thin": shell("<p>Empty</p>"),
  "/blank": "<!doctype html><html><body></body></html>",
  "/boom": shell("<p>x</p><script>setTimeout(()=>{throw new Error('render exploded')},100)</script>"),
};
for (let i = 1; i <= 8; i++) PAGES[`/filler-${i}`] = shell(filler(i));

/** @returns {Promise<{url:string, port:number, close:()=>Promise<void>}>} */
export function startFakeApp(port = 0) {
  const server = http.createServer((req, res) => {
    const url = req.url.split("?")[0];
    if (url === "/api/auth/login") {
      res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": "sid=1; Path=/" });
      return res.end(JSON.stringify({ ok: true }));
    }
    if (url === "/never") return;                       // deliberately never answers
    const body = PAGES[url];
    if (body == null) { res.writeHead(404); return res.end("nope"); }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(body);
  });
  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => {
      const p = server.address().port;
      resolve({
        url: `http://127.0.0.1:${p}`,
        port: p,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { url } = await startFakeApp(Number(process.argv[2] ?? 5599));
  console.log(`fake app on ${url}`);
}
