/**
 * UI integration audit — static analysis that catches the production bugs
 * a real browser test would catch, without needing a running server / DB.
 *
 * What it validates:
 *  1. Dead-link audit — every /api/* URL the client calls must map to a
 *     route registered in server/**.ts. Bare typos, refactor casualties,
 *     and merge-conflict leftovers (the UI calls /api/foo but the server
 *     renamed it /api/foos) all surface as a single failed assertion.
 *  2. React route binding — every <Route path="..."> in client/src/App.tsx
 *     must reference a component that imports cleanly.
 *  3. No duplicate route paths — the SPA router silently picks the first
 *     match for duplicates; this is a common source of "page never loads"
 *     bugs after a feature flag is left half-deleted.
 *
 * Why static and not headless-chromium: catches the same class of bugs
 * as a click-through smoke test, runs in <2s, doesn't need DB/server/
 * /browser binary, and is impossible to skip in CI.
 *
 * Run: npx tsx tests/ui-integration.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { resolve, dirname, join, relative } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __filename = fileURLToPath(import.meta.url);
const __dirname  = dirname(__filename);
const root = resolve(__dirname, "..");

// Pure-JS recursive file enumeration — avoids the shell-quoting traps of
// shelling out to grep on a line that contains backticks and brackets.
function walk(dir: string, exts: Set<string>, out: string[] = []): string[] {
  for (const ent of readdirSync(dir)) {
    if (ent === "node_modules" || ent.startsWith(".")) continue;
    const p = join(dir, ent);
    let st;
    try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) walk(p, exts, out);
    else if (exts.has(ent.slice(ent.lastIndexOf(".")))) out.push(p);
  }
  return out;
}

function scan(globRoot: string, pattern: RegExp): Array<{ file: string; line: number; text: string; match: RegExpMatchArray }> {
  const exts = new Set([".ts", ".tsx", ".mts", ".cts"]);
  const files = walk(resolve(root, globRoot), exts);
  const out: Array<{ file: string; line: number; text: string; match: RegExpMatchArray }> = [];
  // Multi-line patterns (containing \n in source or `s` flag) match across the
  // whole file at once; single-line patterns iterate per-line for line numbers.
  const isMultiline = pattern.flags.includes("s") || pattern.source.includes("\\n");
  for (const f of files) {
    let content: string;
    try { content = readFileSync(f, "utf8"); } catch { continue; }
    const rel = relative(root, f);
    const lines = content.split("\n");

    if (isMultiline) {
      const re = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : pattern.flags + "g");
      let m: RegExpExecArray | null;
      while ((m = re.exec(content)) !== null) {
        // line number = lines before the match start + 1
        const lineNo = content.slice(0, m.index).split("\n").length;
        out.push({ file: rel, line: lineNo, text: lines[lineNo - 1] ?? "", match: m });
      }
    } else {
      for (let i = 0; i < lines.length; i++) {
        const re = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : pattern.flags + "g");
        let m: RegExpExecArray | null;
        while ((m = re.exec(lines[i])) !== null) {
          out.push({ file: rel, line: i + 1, text: lines[i], match: m });
          if (!pattern.global) break;
        }
      }
    }
  }
  return out;
}

let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(cond: any, msg: string): void {
  if (cond) { passed++; }
  else      { failed++; failures.push(msg); }
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

// ── Helpers ─────────────────────────────────────────────────────────────────

// Express path → regex: /:param → ([^/]+), /* → .*
function expressPathToRegex(p: string): RegExp {
  const escaped = p
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replace(/:[A-Za-z_][\w]*/g, "[^/]+")
    .replace(/\\\*/g, ".*");
  return new RegExp("^" + escaped + "$");
}

// ── 1. Collect backend routes ───────────────────────────────────────────────

interface BackendRoute { method: string; path: string; file: string; line: number; }

function collectBackendRoutes(): BackendRoute[] {
  // Match single-path form: app.get("/api/...")  router.post('/api/...')
  // Permit whitespace + newline between `.get(` and the string so multi-line
  // route declarations (the convention in some files) are still captured.
  // `*`, not `+`: a router's root route is the bare string "/", and with `+`
  // it was never collected — so a client calling the mount point itself
  // (GET /api/sso-configs → router.get("/")) read as a dead link.
  const single = scan("server", /(\w+)\.(get|post|put|patch|delete)\(\s*['"`](\/[^'"`]*)['"`]/s);
  const out: BackendRoute[] = [];
  for (const h of single) {
    const m = h.match;
    if (m[1] === "url" || m[1] === "req" || m[1] === "res") continue;
    // Skip lines that are inside JSDoc / block comments (start with `* ` or
    // `/* `) or single-line // comments — code examples in module docs
    // commonly include `app.delete("/api/foo")` syntax samples.
    const trimmed = h.text.trimStart();
    if (trimmed.startsWith("*") || trimmed.startsWith("//")) continue;
    out.push({
      method: m[2].toUpperCase(),
      path:   m[3],
      file:   h.file,
      line:   h.line,
    });
  }
  // Array form: app.get(["/api/foo", "/api/bar"], handler) — emit one
  // BackendRoute per path so dead-link audit recognises both.
  const arrForm = scan("server", /(\w+)\.(get|post|put|patch|delete)\(\[\s*((?:['"`]\/[^'"`]+['"`]\s*,?\s*)+)\]/);
  for (const h of arrForm) {
    const verb = h.match[2].toUpperCase();
    const pathListRaw = h.match[3];
    const pathRe = /['"`](\/[^'"`]+)['"`]/g;
    let pm: RegExpExecArray | null;
    while ((pm = pathRe.exec(pathListRaw)) !== null) {
      out.push({ method: verb, path: pm[1], file: h.file, line: h.line });
    }
  }
  return out;
}

// Aliases declared in routes.ts URL rewriter: PREFIX_ALIASES = [[from, to], ...]
// Every UI call to `from` is routed to `to` at request time, so for the
// dead-link audit `from` is "valid" as long as `to` exists.
function collectUrlAliases(): Array<{ from: string; to: string }> {
  const file = readRouteSource();
  // Look for [string, string] tuples inside PREFIX_ALIASES = [...]
  const startIdx = file.indexOf("PREFIX_ALIASES");
  if (startIdx < 0) return [];
  const tail = file.slice(startIdx);
  // Find the closing bracket of the outer array
  const arrStart = tail.indexOf("[");
  // Heuristic: collect [from, to] pairs until the matching ] depth.
  let depth = 0;
  let end = -1;
  for (let i = arrStart; i < tail.length; i++) {
    if (tail[i] === "[") depth++;
    else if (tail[i] === "]") { depth--; if (depth === 0) { end = i; break; } }
  }
  if (end < 0) return [];
  const body = tail.slice(arrStart, end + 1);
  const out: Array<{ from: string; to: string }> = [];
  const pairRe = /\[\s*['"`](\/[^'"`]+)['"`]\s*,\s*['"`](\/[^'"`]+)['"`]\s*\]/g;
  let m: RegExpExecArray | null;
  while ((m = pairRe.exec(body)) !== null) {
    out.push({ from: m[1], to: m[2] });
  }
  return out;
}

// Collect file → mount prefix mappings. Express subrouters are mounted in
// many places: routes.ts, the subrouter's own file (aiHarnessRoutes.ts has
// `app.use("/api/ai/harness", router)` at the bottom), index.ts, etc. For
// each `app.use("/api/...", routerVar)` we resolve `routerVar` to the file
// where the matching `const routerVar = Router()` lives — that's the file
// whose routes need the prefix applied.
function collectFileToMount(): { fileToMounts: Map<string, string[]>; bareMounts: Map<string, string> } {
  const mountHits = scan("server", /\.use\(\s*['"`](\/api[^'"`]*)['"`][^,]*,(?:[^,]+,)*\s*(\w+)\s*\)/);
  const bareMounts = new Map<string, string>(); // var → prefix (for diagnostics)
  // A single subrouter can be mounted at MULTIPLE prefixes (e.g. socOperations
  // at both /api and /api/soc). Track them all so dead-link resolution can
  // accept either form.
  const fileToMounts = new Map<string, string[]>();
  const add = (file: string, prefix: string) => {
    const list = fileToMounts.get(file) ?? [];
    if (!list.includes(prefix)) list.push(prefix);
    fileToMounts.set(file, list);
  };

  // Step 1: for each mount, locate the var declaration first IN THE SAME FILE,
  // else search for an `import varName from "..."` in the mount's file.
  // Also matches the combined default+named form `import varName, { X } from
  // "..."` (e.g. `import productionSiemRoutes, { buildComplianceReport } from
  // "./routes/productionSiem"`) — without the optional group, every route in
  // that file was unreachable by prefix resolution and reported as a dead
  // link although `app.use('/api/siem', productionSiemRoutes)` mounts them
  // live (Q-101-01, Hotfix Bug Assessment 2026-10-01: 47 false positives,
  // 6 confirmed live by direct HTTP request).
  // Step 1: for each mount, locate the var declaration first IN THE SAME FILE,
  // else search for an `import varName from "..."` in the mount's file.
  // Also matches the combined default+named form `import varName, { X } from
  // "..."` (e.g. `import productionSiemRoutes, { buildComplianceReport } from
  // "./routes/productionSiem"`) — without the optional group, every route in
  // that file was unreachable by prefix resolution and reported as a dead
  // link although `app.use('/api/siem', productionSiemRoutes)` mounts them
  // live (Q-101-01, Hotfix Bug Assessment 2026-10-01: 47 false positives,
  // 6 confirmed live by direct HTTP request).
  const importHits = scan("server", /import\s+(\w+)\s*(?:,\s*\{[^}]*\})?\s+from\s+["']([^"']+)["']/);
  const routerDeclHits = scan("server", /(?:const|let)\s+(\w+)\s*=\s*(?:express\.)?Router\(\)/);

  for (const h of mountHits) {
    const prefix = h.match[1];
    const varName = h.match[2];
    bareMounts.set(varName, prefix);

    // Same-file router declaration?
    const sameFile = routerDeclHits.find(d => d.file === h.file && d.match[1] === varName);
    if (sameFile) {
      add(h.file, prefix);
      continue;
    }
    // Imported router from another file?
    const imp = importHits.find(i => i.file === h.file && i.match[1] === varName);
    if (imp) {
      let src = imp.match[2];
      if (src.startsWith("./") || src.startsWith("../")) {
        const fromDir = dirname(imp.file);
        const p = resolve(root, fromDir, src);
        for (const ext of [".ts", ".tsx", "/index.ts", "/index.tsx"]) {
          const tryPath = p + ext;
          try { statSync(tryPath); add(relative(root, tryPath), prefix); break; } catch {}
        }
      }
    }
  }
  // Factory form: app.use("/api", createIngestAdminRouter()) — the router is
  // built by a function call rather than held in a variable, so the form above
  // never sees it and the file's routes carried no prefix. The first client
  // page to call an ingest-admin route (file-watch) reported every one of its
  // URLs as a dead link while they answered fine. Resolve the factory to the
  // file that declares it: same file first, else a single-line named import.
  const factoryHits = scan("server", /\.use\(\s*['"`](\/api[^'"`]*)['"`][^,]*,(?:[^,]+,)*\s*(\w+)\(\)\s*\)/);
  // …and the same factory called WITH options, which usually spans lines:
  // app.use("/api/sso-configs", createSsoConfigRouter({ … })). The empty-()
  // form above never matched it, so every /api/sso-configs call the Single
  // sign-on page makes read as a dead link. Only a name ending in "Router"
  // counts, so a middleware factory (requireRole("admin")) is not mistaken
  // for the router and its file is not given the prefix.
  for (const h of scan("server", /\.use\(\s*['"`](\/api[^'"`]*)['"`]\s*,\s*(\w+Router)\(/)) {
    if (!factoryHits.some(f => f.file === h.file && f.match[1] === h.match[1] && f.match[2] === h.match[2])) factoryHits.push(h);
  }
  const fnDeclHits = scan("server", /(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\(/);
  const namedImportHits = scan("server", /import\s+\{([^}]+)\}\s+from\s+["']([^"']+)["']/);
  for (const h of factoryHits) {
    const prefix = h.match[1];
    const fn = h.match[2];
    bareMounts.set(`${fn}()`, prefix);
    if (fnDeclHits.some(d => d.file === h.file && d.match[1] === fn)) {
      add(h.file, prefix);
      continue;
    }
    const imp = namedImportHits.find(i => i.file === h.file
      && i.match[1].split(",").map(n => n.trim().split(/\s+as\s+/).pop()).includes(fn));
    if (imp) {
      const src = imp.match[2];
      if (src.startsWith("./") || src.startsWith("../")) {
        const p = resolve(root, dirname(imp.file), src);
        for (const ext of [".ts", ".tsx", "/index.ts", "/index.tsx"]) {
          const tryPath = p + ext;
          try { statSync(tryPath); add(relative(root, tryPath), prefix); break; } catch {}
        }
      }
    }
  }
  // Registrar form: `registerTuningRoutes(router)` — the module neither
  // declares a Router nor returns one; it RECEIVES the caller's router and
  // hangs routes off it. So neither pass above ever sees its file, its routes
  // carry no prefix, and every client URL that reaches them reads as a dead
  // link while answering perfectly — the identical failure the factory form
  // above was added for. It surfaced the same way too: the first client page
  // to call one of those routes (the offense page's "Tune") reported
  //     ✗ /api/siem/offenses/{…}
  // for a route the server had been serving since the day it was written.
  // Resolve the callee to the file that EXPORTS it and give that file the
  // mounts the router it was handed already carries.
  const registrarHits = scan("server", /\b(register[A-Za-z0-9_]*)\s*\(\s*(\w+)\s*\)/);
  const exportedFnHits = scan("server", /export\s+(?:async\s+)?function\s+(\w+)\s*\(/);
  for (const h of registrarHits) {
    const fn = h.match[1];
    const trimmed = h.text.trimStart();
    if (trimmed.startsWith("*") || trimmed.startsWith("//")) continue;
    // Only a router that is itself mounted somewhere can lend its prefix.
    const inherited = fileToMounts.get(h.file) ?? [];
    if (inherited.length === 0) continue;
    const decl = exportedFnHits.find(d => d.match[1] === fn && d.file !== h.file);
    if (!decl) continue;
    for (const prefix of inherited) add(decl.file, prefix);
  }
  return { fileToMounts, bareMounts };
}

// ── 2. Collect client API calls ─────────────────────────────────────────────

interface ClientCall { url: string; file: string; line: number; isPrefix: boolean; }

function collectClientApiCalls(): ClientCall[] {
  const hits = scan("client/src", /['"`](\/api\/[A-Za-z0-9_\-\/]+)/);
  const out: ClientCall[] = [];
  for (const h of hits) {
    const beforeMatch = h.text.slice(0, (h.match.index ?? 0));
    if (/^\s*\/\//.test(beforeMatch)) continue;
    // Skip string-prototype cache-key predicates — `.startsWith("/api/x")`,
    // `.includes("/api/x")`, `.endsWith(...)` inside an invalidateQueries
    // ({ predicate }) block match query-key PREFIXES for cache invalidation;
    // they are NOT outgoing fetch URLs. A bare prefix like "/api/netflow" or
    // "/api/dashboard-data" has no backend route of its own (only deeper paths
    // like "/api/netflow/flows" do), so treating it as a call yields a false
    // "dead link".
    if (/\.(?:startsWith|includes|endsWith|match)\(\s*$/.test(beforeMatch)) continue;
    // queryKey:["/api/foo", id] and queryKey:["/api/foo"] are React
    // Query cache keys, NOT outgoing fetches — they're just identifiers
    // and the actual URL may be different (or constructed in queryFn).
    // Treat them as prefixes so they match any deeper backend route AND
    // they always parameterise at use time.
    const inQueryKey = /\bqueryKey\s*[:=]\s*\[/.test(beforeMatch)
                    || /\bqueryKey\s*[:=]\s*$/.test(beforeMatch);
    const raw = h.match[1];
    const afterIdx = (h.match.index ?? 0) + h.match[0].length;
    const afterChar = h.text.charAt(afterIdx);
    const isPrefix = raw.endsWith("/") || afterChar === "$" || inQueryKey;
    const url = raw.replace(/\/+$/, "");
    out.push({ url, file: h.file, line: h.line, isPrefix });
  }
  return out;
}

// ── 3. Collect React routes ────────────────────────────────────────────────

interface ReactRoute { path: string; component: string; line: number; switchIdx: number; }

function collectReactRoutes(): ReactRoute[] {
  const appTsx = readFileSync(resolve(root, "client/src/App.tsx"), "utf8");
  const lines = appTsx.split("\n");
  const out: ReactRoute[] = [];
  const re = /<Route\s+path=["']([^"']+)["']\s+component=\{(\w+)\}/;
  // Track which <Switch>...</Switch> block we're inside so the "duplicate
  // paths" check can scope to a single Switch. The logged-out / licensed-
  // out / main-app branches each open their own Switch with separate path
  // namespaces; "/" appearing in two of them is legitimate, not a bug.
  let switchIdx = -1;
  for (let i = 0; i < lines.length; i++) {
    if (/<Switch>/.test(lines[i]))  switchIdx += 1;
    const m = re.exec(lines[i]);
    if (m) out.push({ path: m[1], component: m[2], line: i + 1, switchIdx });
  }
  return out;
}

// ── Run ─────────────────────────────────────────────────────────────────────

console.log("\n═══════════════════════════════════════════════════");
console.log("  UI Integration Audit");
console.log("═══════════════════════════════════════════════════");

section("Inventory");
const backendRoutes = collectBackendRoutes();
const { fileToMounts, bareMounts } = collectFileToMount();
const clientCalls = collectClientApiCalls();
const reactRoutes = collectReactRoutes();

console.log(`  backend routes:   ${backendRoutes.length}`);
console.log(`  router mounts:    ${bareMounts.size}  (${fileToMounts.size} resolved to files)`);
console.log(`  client API call sites: ${clientCalls.length}`);
console.log(`  React routes:     ${reactRoutes.length}`);

assert(backendRoutes.length > 100, `backend route count plausible (${backendRoutes.length})`);
assert(clientCalls.length > 100,   `client API call count plausible (${clientCalls.length})`);
assert(reactRoutes.length > 20,    `React route count plausible (${reactRoutes.length})`);

// Resolve absolute paths for each backend route. A single file may be
// mounted at multiple prefixes (socOperations: /api AND /api/soc), so we
// emit one resolved entry per (mount × route) combination.
function resolveBackendPaths(r: BackendRoute): string[] {
  const prefixes = fileToMounts.get(r.file);
  if (!prefixes || prefixes.length === 0) return [r.path];
  // A router's "/" mounted at /api/x answers on /api/x itself (Express routing
  // is not strict about the trailing slash), which is the URL a client calls.
  return prefixes.map(prefix => r.path.startsWith(prefix) ? r.path : r.path === "/" ? prefix : prefix + r.path);
}

const backendRegexes = backendRoutes.flatMap(r =>
  resolveBackendPaths(r).map(resolved => ({
    ...r,
    resolved,
    regex: expressPathToRegex(resolved),
  })),
);

section("Dead-link audit — every UI /api/... must have a backend route");
const aliases = collectUrlAliases();
const aliasFrom = new Set(aliases.map(a => a.from));
const aliasPrefixes = aliases.map(a => ({ from: a.from + "/", to: a.to + "/" }));
const deadLinks = new Map<string, ClientCall[]>();
// Allowlist: false positives from substring URLs or partial paths
const ALLOW = new Set<string>([
  "/api",        // bare /api/ prefix in string concat
  "/api/",
]);
for (const call of clientCalls) {
  if (ALLOW.has(call.url)) continue;
  // Skip URLs that look like the prefix part of a string concat
  if (/[$`]/.test(call.url)) continue;
  // Strip query/hash if accidentally captured
  let cleanUrl = call.url.split("?")[0].split("#")[0];
  // Apply URL aliases — UI may call the legacy URL knowing the rewriter
  // routes it. Treat the alias target as the resolved URL.
  if (aliasFrom.has(cleanUrl)) {
    cleanUrl = aliases.find(a => a.from === cleanUrl)!.to;
  } else {
    for (const ap of aliasPrefixes) {
      if (cleanUrl.startsWith(ap.from)) {
        cleanUrl = ap.to + cleanUrl.slice(ap.from.length);
        break;
      }
    }
  }
  // Template-literal-prefix shape:
  //   `/api/foo/${id}`  or  `/api/foo${suffix}`
  // The captured URL is a *prefix*; the real request URL adds segments
  // at runtime. Probe with synthetic suffixes that a parameterised
  // backend route (/api/foo/:id) would accept.
  const isPrefix = call.isPrefix;
  // Always try the exact match first — a queryKey OR a literal fetch URL
  // may be both a prefix AND an exact-match path. Only fall through to
  // prefix probes if exact fails.
  let hit = backendRegexes.find(b => b.regex.test(cleanUrl));
  if (!hit && isPrefix) {
    hit = backendRegexes.find(b => b.regex.test(cleanUrl + "/X"))
       || backendRegexes.find(b => b.regex.test(cleanUrl + "X"))
       || backendRegexes.find(b => b.resolved.startsWith(cleanUrl + "/"))
       // Multi-segment prefix: the UI URL `/api/entities/${t}/${v}/dossier`
       // statically captures only `/api/entities`. If any backend route has
       // this as a prefix (with at least one extra segment), assume the
       // UI is calling that fully-resolved variant.
       || backendRegexes.find(b => {
            const segs = b.resolved.split("/").filter(Boolean);
            const prefixSegs = cleanUrl.split("/").filter(Boolean);
            if (segs.length <= prefixSegs.length) return false;
            for (let i = 0; i < prefixSegs.length; i++) {
              if (segs[i] !== prefixSegs[i] && !segs[i].startsWith(":")) return false;
            }
            return true;
          });
  }
  if (!hit) {
    const key = isPrefix ? cleanUrl + "/{…}" : cleanUrl;
    if (!deadLinks.has(key)) deadLinks.set(key, []);
    deadLinks.get(key)!.push(call);
  }
}

// Some legitimate "endpoints" are actually constants used to namespace
// query keys (React Query) where the prefix is later concatenated. Drop
// any URL we couldn't match BUT that's only ever used inside a queryKey
// array — those resolve to a real endpoint via interpolation.
const reallyDead = [...deadLinks.entries()].filter(([url, _]) => {
  // Very short URLs (3 segments or fewer) are usually query-key prefixes;
  // their concatenated longer form will appear elsewhere.
  const segments = url.split("/").filter(Boolean).length;
  if (segments < 2) return false;
  return true;
});

assert(
  reallyDead.length === 0,
  `${reallyDead.length} dead UI → backend links`,
);
if (reallyDead.length > 0 && reallyDead.length <= 30) {
  console.log("\n  Dead links found:");
  for (const [url, calls] of reallyDead.slice(0, 30)) {
    console.log(`    ✗ ${url}`);
    for (const c of calls.slice(0, 3)) {
      console.log(`        ${c.file}:${c.line}`);
    }
  }
} else if (reallyDead.length > 30) {
  console.log(`\n  ${reallyDead.length} dead links — listing first 10:`);
  for (const [url, calls] of reallyDead.slice(0, 10)) {
    console.log(`    ✗ ${url}  (${calls[0].file}:${calls[0].line})`);
  }
}

section("React routes — every <Route path=...> must reference an imported component");
const appTsx = readFileSync(resolve(root, "client/src/App.tsx"), "utf8");
const imported = new Set<string>();
// Match React import lines: `import Foo from ...`  and `import { Foo, Bar } from ...`
const importRe = /import\s+(?:\{([^}]+)\}|(\w+))\s+from\s+["'][^"']+["']/g;
let m: RegExpExecArray | null;
while ((m = importRe.exec(appTsx)) !== null) {
  if (m[1]) {
    for (const part of m[1].split(",")) {
      const name = part.trim().split(/\s+as\s+/i)[0].trim();
      if (name) imported.add(name);
    }
  } else if (m[2]) {
    imported.add(m[2]);
  }
}
// Also detect lazy()-bound components: `const Foo = lazy(() => import("..."))`
// App.tsx binds routes via lazyWithReload() (a lazy() wrapper that retries a failed
// dynamic import once), so match both lazy( and lazyWithReload( — otherwise every
// lazyWithReload-bound page reads as "unimported" and every route referencing it
// falsely fails (QA-002).
const lazyRe = /(?:const|let|var)\s+(\w+)\s*=\s*lazy(?:WithReload)?\s*\(/g;
while ((m = lazyRe.exec(appTsx)) !== null) imported.add(m[1]);
// Components defined locally in App.tsx (small inline wrappers) count as
// available too.
const localFnRe = /function\s+(\w+)\s*\(/g;
while ((m = localFnRe.exec(appTsx)) !== null) imported.add(m[1]);
const localConstRe = /(?:const|let)\s+(\w+)\s*=\s*\(/g;
while ((m = localConstRe.exec(appTsx)) !== null) imported.add(m[1]);

const unboundRoutes = reactRoutes.filter(r => !imported.has(r.component));
assert(
  unboundRoutes.length === 0,
  `${unboundRoutes.length} React routes reference an unimported component`,
);
for (const r of unboundRoutes) {
  console.log(`    ✗ <Route path="${r.path}" component={${r.component}} />  (App.tsx:${r.line})`);
}

section("No duplicate React route paths within the same <Switch>");
const dupes: Array<{ key: string; routes: ReactRoute[] }> = [];
{
  const bySwitchPath = new Map<string, ReactRoute[]>();
  for (const r of reactRoutes) {
    const key = `${r.switchIdx}|${r.path}`;
    if (!bySwitchPath.has(key)) bySwitchPath.set(key, []);
    bySwitchPath.get(key)!.push(r);
  }
  for (const [key, list] of bySwitchPath) {
    if (list.length > 1) dupes.push({ key, routes: list });
  }
}
assert(
  dupes.length === 0,
  `${dupes.length} duplicate React route paths within a single <Switch>`,
);
for (const d of dupes) {
  console.log(`    ✗ Switch #${d.routes[0].switchIdx} declares "${d.routes[0].path}" ${d.routes.length} times`);
  for (const r of d.routes) console.log(`        App.tsx:${r.line}  (component=${r.component})`);
}

section("No duplicate backend (method + path)");
const backendDupes: { method: string; path: string; files: string[] }[] = [];
const seen = new Map<string, BackendRoute[]>();
for (const r of backendRoutes) {
  for (const resolved of resolveBackendPaths(r)) {
    const key = `${r.method} ${resolved}`;
    if (!seen.has(key)) seen.set(key, []);
    seen.get(key)!.push(r);
  }
}
for (const [key, list] of seen) {
  // dedupe by file:line so the same route appearing under multiple mounts
  // (its file mounted at /api AND /api/soc) doesn't self-report as a dupe.
  const uniq = Array.from(new Map(list.map(l => [`${l.file}:${l.line}`, l])).values());
  if (uniq.length > 1) {
    const path = key.split(" ")[1];
    backendDupes.push({
      method: uniq[0].method,
      path,
      files:  uniq.map(l => `${l.file}:${l.line}`),
    });
  }
}

// Baseline allowlist — the audit was added against a codebase that already
// had 59 duplicate-route violations. Rather than block CI on all of them,
// snapshot the current state into a baseline file and only fail on NEW
// violations. The baseline shrinks as duplicates are removed; the test
// then enforces the new (lower) ceiling.
const baselinePath = resolve(root, "tests/ui-integration-baseline.json");
let baseline: { duplicateBackendRoutes: string[] } = { duplicateBackendRoutes: [] };
try { baseline = JSON.parse(readFileSync(baselinePath, "utf8")); } catch { /* no baseline yet */ }

const currentDupeKeys = backendDupes.map(d => `${d.method} ${d.path}`).sort();
const baselineKeys = new Set(baseline.duplicateBackendRoutes);
const newDupes = currentDupeKeys.filter(k => !baselineKeys.has(k));
const fixedDupes = [...baselineKeys].filter(k => !currentDupeKeys.includes(k));

if (fixedDupes.length > 0) {
  console.log(`    ✓ ${fixedDupes.length} duplicate(s) fixed since baseline — update baseline file`);
  for (const f of fixedDupes.slice(0, 10)) console.log(`        - ${f}`);
}

assert(
  newDupes.length === 0,
  `${newDupes.length} NEW duplicate backend route(s) introduced (baseline: ${baseline.duplicateBackendRoutes.length}, current: ${currentDupeKeys.length})`,
);
for (const d of newDupes) {
  const detail = backendDupes.find(b => `${b.method} ${b.path}` === d);
  console.log(`    ✗ NEW: ${d}`);
  if (detail) for (const f of detail.files) console.log(`        ${f}`);
}
if (newDupes.length === 0 && backendDupes.length > 0) {
  console.log(`    ⚠ ${backendDupes.length} pre-existing duplicate(s) tracked in baseline — fix them to shrink the list`);
}

section("Authentication coverage — every /api/* mutation requires auth");
let unauthed = 0;
let unauthedRoutes: BackendRoute[] = [];
for (const r of backendRoutes) {
  if (r.method === "GET") continue;             // GETs allowed unauthed (some health probes)
  if (!r.path.startsWith("/api/")) continue;    // skip non-API
  // Look at the route declaration line + following lines through end of
  // handler body for any auth signal: middleware (literal or via ...spread
  // of a const named *mw* / *middleware*) OR a manual session check
  // (`req.session.nativeUserId` etc.) OR explicit HMAC/node-secret check.
  let block = "";
  let fileText = "";
  let fileLines: string[] = [];
  try {
    fileText = readFileSync(resolve(root, r.file), "utf8");
    fileLines = fileText.split("\n");
    // Grab declaration line + 60 following lines (covers most handler bodies)
    block = fileLines.slice(r.line - 1, r.line + 60).join("\n");
  } catch { continue; }
  // `authenticateAgent` is the agent Bearer-key primitive (routes.ts:4360) — it
  // 401s on a missing/invalid/suspended key (and enforces mTLS cert-pinning when
  // enrolled); the six /api/agents/* mutations call it as `const a = await
  // authenticateAgent(req,res); if (!a) return;`. `getLogAgentConfigsByTokenHash`
  // / `getApiKeyByHash` are the token-hash lookups the /api/logs/ingest path
  // used to resolve+authenticate the caller (401 on no match) — that handler now
  // calls the shared `resolveIngestAuth` resolver (Bearer agent token → X-API-Key
  // with the full per-key policy), so the resolver's name is the auth signal.
  // `consumeAgentEnrollmentToken` is the fleet-enrollment credential check
  // (POST /api/agents/enroll). The route carries no session and no agent key —
  // a machine being installed has neither yet — so the SHARED enrollment token
  // in X-Enrollment-Token IS the credential: the storage call looks it up by
  // SHA-256 and atomically refuses one that is unknown, expired, revoked or out
  // of uses, returning null, and the handler 401s. Listed for the same reason
  // as authenticateAgent above: a real authentication primitive this file's
  // browser-session heuristic has no way to recognise. NOT added to isPublic —
  // the route is not public, and the tenant it enrols into comes from the token
  // ROW rather than the request body.
  // `resolveIntegrationByToken` is the ticket-webhook credential check
  // (POST /api/integrations/tickets/webhook/:provider): Jira and ServiceNow
  // have no ExSIEM session, so the integration's shared secret in
  // X-Webhook-Token / ?token= IS the credential — looked up by hash, 401 on
  // no match, before the payload is read. Same reason as authenticateAgent.
  // These are strong signals the browser-session heuristic doesn't recognize.
  const AUTH_SIGNAL = /isAuthenticated|authMiddleware|requireAuth|requireAdmin|requireContentDev|requireAnalyst|requireRole|webhookAuth|apiKeyAuth|ingestAuth|\.\.\.mw\b|\.\.\.middleware\b|\.\.\.authMw\b|req\.session\.\w+|\(req\.session as any\)\.\w+|verifyNodeSecret|verifyAgentToken|verifyWebhookSignature|verifyApiKey|hmacVerify|verifyHmacSignature|req\.body\.apiKey|\bapiKey\b\s*[,}]|timingSafeEqual|authenticateAgent|consumeAgentEnrollmentToken|getLogAgentConfigsByTokenHash|getApiKeyByHash|resolveIngestAuth|resolveIntegrationByToken/;
  // A route that spreads a middleware array (`app.post(path, ...chain, …)`)
  // carries whatever that array holds — agentQueryPackRoutes.ts declares
  // `const chain = [isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation]`
  // above its routes, outside the declaration-onward window read above. Resolve
  // each spread on the declaration line to its `const NAME = [ … ]` in the same
  // file and look for the auth signal in what that array actually lists — a
  // chain with no auth middleware in it is still caught, whatever it is called.
  const spreadAuth = (() => {
    const declLine = fileLines[r.line - 1] ?? "";
    for (const m of declLine.matchAll(/\.\.\.(\w+)/g)) {
      const def = new RegExp(`\\bconst\\s+${m[1]}\\s*(?::[^=]+)?=\\s*\\[([^\\]]*)\\]`).exec(fileText);
      if (def && AUTH_SIGNAL.test(def[1])) return true;
    }
    return false;
  })();
  const hasAuth = AUTH_SIGNAL.test(block) || spreadAuth;
  // Exempt explicit "public" endpoints. The passkey login ceremony
  // (options → verify) and SSO discovery / the IdP callback are pre-session by
  // definition: the WebAuthn assertion or the IdP's signed response IS the
  // credential, and a session exists only once they have been verified.
  const isPublic = /\/api\/(auth\/(login|register|callback|mfa-login|logout|saml\/|passkeys\/login\/(options|verify)|sso\/(discover|[^/]+\/callback))|health|status|webhooks\/(ingest|callback)|ingest\/|setup-status|license\/(verify|activate)|nodes\/register|nodes\/heartbeat|cluster\/.*\/heartbeat|node-heartbeat|webhook-receivers\/|fluentbit\/|bindplane\/|cluster\/(nodes\/register|logs\/forward))/.test(r.path);
  if (!hasAuth && !isPublic) {
    unauthed++;
    if (unauthedRoutes.length < 30) unauthedRoutes.push(r);
  }
}
assert(
  unauthed === 0,
  `${unauthed} mutating /api routes appear to skip authentication`,
);
for (const r of unauthedRoutes) {
  console.log(`    ✗ ${r.method} ${r.path}  (${r.file}:${r.line})`);
}

// ── Summary ─────────────────────────────────────────────────────────────────

console.log("\n═══════════════════════════════════════════════════");
console.log(`  ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failures.length > 0) {
  console.log("\nFailures:");
  failures.forEach(f => console.log(`  ❌ ${f}`));
  process.exit(1);
}
console.log("\n✅ UI integration audit passed");
