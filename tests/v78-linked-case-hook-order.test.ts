/**
 * Gate for EXPANDED-V78-001 — the React hook-order crash that made every offense
 * investigation unopenable.
 *
 * `LinkedCaseButton` in client/src/pages/offense-detail.tsx called `useQuery` for
 * the linked case, returned a disabled placeholder while `linkedLoading && !existing`,
 * and only THEN declared `useMutation`. So the first render ran one hook fewer than
 * the render after `/api/cases?offenseId=…` resolved. React counts hooks per render,
 * refuses a changed count, and threw invariant #310 — and because the throw happens
 * during render it takes the whole subtree with it: an analyst following the
 * **Investigate** link got the production error boundary instead of the offense
 * workspace, with every underlying API answering 200.
 *
 * ─── Why this gate renders in a real browser ────────────────────────────────────
 * A regex over the source could assert "useMutation appears before the return", but
 * this repo has already shipped a gate that could not fail, and a source pin proves
 * nothing about what React does at runtime. The defect only exists across TWO renders
 * with a state transition in between, so the gate reproduces exactly that: it builds
 * the REAL component with vite, mounts it under a real QueryClient in headless Chrome,
 * holds the linked-case fetch open so the loading render definitely happens, then
 * resolves it and reads the DOM.
 *
 * Reintroducing the defect (moving `useMutation` back below the early return) makes
 * section A go red with the literal production symptom:
 *     ERROR BOUNDARY: Minified React error #310
 * — verified before this gate was committed.
 *
 * Section B is a repo-wide static analyzer over the TypeScript AST (not a regex): it
 * walks every component and custom hook in client/src and fails any hook call that is
 * only reachable after a conditional return, or that sits inside a conditional or
 * loop. That generalises the fix to the whole client, since this bug class is
 * invisible until the one state transition that triggers it.
 *
 * Requires a Chrome/Chromium binary for section A (CI installs one;
 * PUPPETEER_EXECUTABLE_PATH overrides). Where the browser is mandatory — CI, or
 * EXSIEM_REQUIRE_BROWSER=1 — its absence FAILS: a browser gate that quietly
 * no-ops is the decoration this repo's working agreements forbid. Anywhere else
 * a missing browser is said out loud as NOT VERIFIED, section B still runs, and
 * the exit code reports section B alone — the first version failed instead,
 * which made a laptop without Chrome indistinguishable from a broken component
 * (2.1313.0 audit, L-04).
 *
 * Run:  npx tsx tests/v78-linked-case-hook-order.test.ts
 */
import { existsSync, mkdirSync, rmSync, writeFileSync, readFileSync, readdirSync, statSync } from "fs";
import { dirname, resolve, join, extname, relative } from "path";
import { fileURLToPath } from "url";
import http from "http";
import ts from "typescript";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// Inside node_modules so the fixture resolves react/vite/@ aliases from the repo's
// own tree, and so it can never be mistaken for shipped source.
const GATE_DIR = resolve(ROOT, "node_modules/.exsiem-hookgate");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; failures.push(label); console.log(`  ✗ ${label}`); }
}
/** Set when section A could not run for want of a browser where one is not mandatory. */
let browserNotVerified = false;
/** CI provisions Chrome and says nothing else, so there a missing browser is a broken job, not a skip. */
const browserRequired = () =>
  process.env.EXSIEM_REQUIRE_BROWSER === "1" || process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";

// ── Fixture ─────────────────────────────────────────────────────────────────
// Mounts the REAL exported LinkedCaseButton. `resolveLinked` keeps the linked-case
// request pending until the test releases it, which guarantees the loading render
// happens first — without that the transition under test may never occur.
const MAIN_TSX = `
import React from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { LinkedCaseButton } from "@/pages/offense-detail";

(window as any).__gate = { errors: [] as string[], resolveLinked: null as any, navigated: null as any };

const pending = new Promise<any[]>((res) => { (window as any).__gate.resolveLinked = res; });
const realFetch = window.fetch.bind(window);
window.fetch = (async (input: any, init?: any) => {
  const url = String(typeof input === "string" ? input : input?.url ?? "");
  if (url.includes("/api/cases?offenseId=")) {
    const rows = await pending;
    return new Response(JSON.stringify(rows), { status: 200, headers: { "Content-Type": "application/json" } });
  }
  return realFetch(input, init);
}) as any;

const origError = console.error.bind(console);
console.error = (...a: any[]) => { (window as any).__gate.errors.push(a.map(String).join(" ")); origError(...a); };
window.addEventListener("error", (e) => (window as any).__gate.errors.push(String(e.message)));

class Boundary extends React.Component<{ children: React.ReactNode }, { err: any }> {
  state = { err: null as any };
  static getDerivedStateFromError(err: any) { return { err }; }
  componentDidCatch(err: any) { (window as any).__gate.errors.push("BOUNDARY: " + (err?.message ?? String(err))); }
  render() {
    return this.state.err
      ? <div data-testid="boundary">ERROR BOUNDARY: {String(this.state.err?.message ?? this.state.err)}</div>
      : this.props.children;
  }
}

const offense = { id: "off-1", title: "Demo ransomware offense", severity: "critical" } as any;
const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
createRoot(document.getElementById("root")!).render(
  <Boundary><QueryClientProvider client={qc}><LinkedCaseButton offense={offense} /></QueryClientProvider></Boundary>
);
`;

const INDEX_HTML = `<!doctype html><html><head><meta charset="utf-8"><title>hook gate</title></head>
<body><div id="root"></div><script type="module" src="/main.tsx"></script></body></html>`;

const VITE_CONFIG = `
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";
const REPO = ${JSON.stringify(ROOT)};
const GATE = ${JSON.stringify(GATE_DIR)};
export default defineConfig({
  root: GATE,
  logLevel: "warn",
  define: { __APP_VERSION__: JSON.stringify("0.0.0-gate") },
  plugins: [react()],
  resolve: { alias: {
    "@": path.resolve(REPO, "client/src"),
    "@shared": path.resolve(REPO, "shared"),
    "@assets": path.resolve(REPO, "attached_assets"),
  } },
  build: { outDir: path.join(GATE, "dist"), emptyOutDir: true, sourcemap: false, minify: false },
});
`;

function resolveBrowser(): string | null {
  if (process.env.PUPPETEER_EXECUTABLE_PATH) return process.env.PUPPETEER_EXECUTABLE_PATH;
  return null; // fall through to puppeteer's own download, then the PW cache
}

async function renderSection() {
  console.log("\n── A. LinkedCaseButton in a real browser (EXPANDED-V78-001) ──");

  rmSync(GATE_DIR, { recursive: true, force: true });
  mkdirSync(GATE_DIR, { recursive: true });
  writeFileSync(join(GATE_DIR, "main.tsx"), MAIN_TSX);
  writeFileSync(join(GATE_DIR, "index.html"), INDEX_HTML);
  writeFileSync(join(GATE_DIR, "vite.config.mts"), VITE_CONFIG);

  const { build } = await import("vite");
  await build({ configFile: join(GATE_DIR, "vite.config.mts") } as any);
  ok(existsSync(join(GATE_DIR, "dist/index.html")), "the real offense-detail module builds into the gate fixture");

  const DIST = join(GATE_DIR, "dist");
  const MIME: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
  const server = http.createServer((req, res) => {
    const rel = (req.url || "/").split("?")[0];
    const p = join(DIST, rel === "/" ? "index.html" : rel);
    if (!p.startsWith(DIST) || !existsSync(p)) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { "Content-Type": MIME[extname(p)] || "application/octet-stream" });
    res.end(readFileSync(p));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as any).port;

  const pptr = (await import("puppeteer")).default;
  let execPath = resolveBrowser();
  if (!execPath) {
    // Awaited: puppeteer 25 made executablePath() async. Passing its Promise to
    // existsSync answered false, so CI installed Chrome and the gate said NONE.
    try { const p = await pptr.executablePath(); if (p && existsSync(p)) execPath = p; } catch { /* not downloaded */ }
  }
  if (!execPath && existsSync("/opt/pw-browsers/chromium")) execPath = "/opt/pw-browsers/chromium";
  if (execPath && !existsSync(execPath)) {
    // An explicit path that points at nothing is an operator error, not a
    // missing prerequisite: say which, rather than crashing inside launch().
    ok(false, `PUPPETEER_EXECUTABLE_PATH=${execPath} does not exist`);
    server.close();
    return;
  }
  if (!execPath) {
    server.close();
    if (browserRequired()) {
      ok(false, "a Chrome/Chromium binary is available (NONE — CI installs Chrome, and EXSIEM_REQUIRE_BROWSER=1 makes it mandatory; install one or set PUPPETEER_EXECUTABLE_PATH)");
      return;
    }
    // No browser is a different fact from a failing render, and the two must
    // not share a verdict. Section B still runs; the summary says what did not.
    browserNotVerified = true;
    console.log(
      "\n  ⚠️  no Chrome/Chromium binary found — section A NOT VERIFIED here (static analyzer only).\n" +
      "      This is a partial run, not a pass of the render check. CI installs Chrome and fails without it;\n" +
      "      install one or set PUPPETEER_EXECUTABLE_PATH, or set EXSIEM_REQUIRE_BROWSER=1 to make this a failure.\n",
    );
    return;
  }
  ok(true, `a Chrome/Chromium binary is available (${execPath})`);

  // A short temp root for the launch: a long TMPDIR puts Chromium's socket path over its limit (tests/_browser.ts).
  const { withShortTmp } = await import("./_browser");
  const browser = await withShortTmp((env) => pptr.launch({ headless: true, executablePath: execPath, env, args: ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"] }));
  try {
    // Scenario 1 — the lookup resolves EMPTY: disabled "Case" → "Create Case".
    {
      const page = await browser.newPage();
      await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "networkidle0" });
      await page.waitForFunction("!!window.__gate?.resolveLinked", { timeout: 20000 });
      await page.waitForSelector("#root button, [data-testid=boundary]", { timeout: 20000 });

      const loadingText = (await page.$eval("#root", (e: any) => e.textContent?.trim() ?? ""));
      const loadingDisabled = await page.evaluate(() => document.querySelector("#root button")?.hasAttribute("disabled"));
      ok(loadingText === "Case", `while the lookup is pending the control reads "Case" (got ${JSON.stringify(loadingText)})`);
      ok(loadingDisabled === true, "while the lookup is pending the control is disabled");

      await page.evaluate(() => (window as any).__gate.resolveLinked([]));
      await new Promise((r) => setTimeout(r, 1200));

      const resolvedText = await page.$eval("#root", (e: any) => e.textContent?.trim() ?? "");
      const errors: string[] = await page.evaluate(() => (window as any).__gate.errors);
      const boundary = await page.$("[data-testid=boundary]");

      ok(boundary === null, `no error boundary after the lookup resolves (DOM: ${JSON.stringify(resolvedText.slice(0, 120))})`);
      ok(!errors.some((e) => /error #310|Rendered more hooks|Rules of Hooks|order of Hooks/i.test(e)),
         `no React hook-order error across the transition (captured: ${JSON.stringify(errors.slice(0, 2))})`);
      ok(resolvedText === "Create Case", `the control becomes "Create Case" (got ${JSON.stringify(resolvedText)})`);
      ok((await page.evaluate(() => document.querySelector("#root button")?.hasAttribute("disabled"))) === false,
         "the resolved control is enabled");
      await page.close();
    }

    // Scenario 2 — the lookup resolves an EXISTING case: disabled "Case" → the
    // navigable linked-case control. Same hook transition, other branch.
    {
      const page = await browser.newPage();
      await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "networkidle0" });
      await page.waitForFunction("!!window.__gate?.resolveLinked", { timeout: 20000 });
      await page.waitForSelector("#root button, [data-testid=boundary]", { timeout: 20000 });
      await page.evaluate(() => (window as any).__gate.resolveLinked([{ id: "case-9", status: "open" }]));
      await new Promise((r) => setTimeout(r, 1200));

      const errors: string[] = await page.evaluate(() => (window as any).__gate.errors);
      const boundary = await page.$("[data-testid=boundary]");
      const text = await page.$eval("#root", (e: any) => e.textContent?.trim() ?? "");
      ok(boundary === null, "no error boundary when the lookup finds an existing case");
      ok(!errors.some((e) => /error #310|Rendered more hooks|Rules of Hooks/i.test(e)),
         "no React hook-order error on the existing-case branch");
      ok(text === "Case", `the control reads "Case" for an existing linked case (got ${JSON.stringify(text)})`);
      ok((await page.$("[data-testid=button-open-linked-case]")) !== null,
         "the existing-case control is the navigable linked-case button");
      await page.close();
    }
  } finally {
    await browser.close();
    server.close();
  }
}

// ── B. Repo-wide rules-of-hooks analyzer ────────────────────────────────────
/** A `useX(...)` call — React's own naming rule for what counts as a hook. */
function isHookCall(node: ts.Node): node is ts.CallExpression {
  if (!ts.isCallExpression(node)) return false;
  const e = node.expression;
  const name = ts.isIdentifier(e) ? e.text
    : ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.name) ? e.name.text
    : null;
  return !!name && /^use[A-Z]/.test(name);
}
function hookName(node: ts.CallExpression): string {
  const e = node.expression;
  return ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : "use?";
}
/** Components and custom hooks: React only enforces its rules inside these. */
function isComponentOrHookName(name: string): boolean {
  return /^[A-Z]/.test(name) || /^use[A-Z]/.test(name);
}

interface Violation { file: string; line: number; hook: string; why: string }

/**
 * Walk one function body's TOP-LEVEL statement list in order. Once a statement can
 * return, every later hook call is conditional — that is the EXPANDED-V78-001 shape.
 * Hook calls nested inside an if/loop/try are flagged directly.
 */
function scanFunctionBody(body: ts.Block, sf: ts.SourceFile, file: string, out: Violation[]) {
  let sawConditionalReturn = false;

  const isFunctionLike = (n: ts.Node) =>
    ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n)
    || ts.isClassDeclaration(n) || ts.isClassExpression(n) || ts.isMethodDeclaration(n);

  /**
   * Does this statement contain a `return` that belongs to the COMPONENT, i.e. one
   * that can end this render? A `return` inside a nested function ends that
   * function, not the render, so it must not arm the "everything after here is
   * conditional" flag — and the statement itself being a nested `function foo() {…}`
   * declaration is the commonest case: an early version of this analyzer counted
   * those and reported 15 phantom violations in log-sources.tsx, every one a helper
   * declared above the component's hooks.
   */
  function containsReturn(node: ts.Node): boolean {
    if (isFunctionLike(node)) return false;
    let found = false;
    const walk = (n: ts.Node) => {
      if (found) return;
      if (isFunctionLike(n)) return;
      if (ts.isReturnStatement(n)) { found = true; return; }
      ts.forEachChild(n, walk);
    };
    ts.forEachChild(node, walk);
    return found;
  }

  /** Hook calls inside `node`, excluding any nested function (its own scope). */
  function hooksIn(node: ts.Node): ts.CallExpression[] {
    const hits: ts.CallExpression[] = [];
    const walk = (n: ts.Node) => {
      if (ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n)
          || ts.isClassDeclaration(n) || ts.isClassExpression(n)) return;
      if (isHookCall(n)) hits.push(n);
      ts.forEachChild(n, walk);
    };
    walk(node);
    return hits;
  }

  const CONDITIONAL = new Set<ts.SyntaxKind>([
    ts.SyntaxKind.IfStatement, ts.SyntaxKind.ForStatement, ts.SyntaxKind.ForOfStatement,
    ts.SyntaxKind.ForInStatement, ts.SyntaxKind.WhileStatement, ts.SyntaxKind.DoStatement,
    ts.SyntaxKind.SwitchStatement, ts.SyntaxKind.TryStatement,
  ]);

  for (const stmt of body.statements) {
    const hooks = hooksIn(stmt);
    if (hooks.length) {
      if (sawConditionalReturn) {
        for (const h of hooks) {
          const { line } = sf.getLineAndCharacterOfPosition(h.getStart(sf));
          out.push({ file, line: line + 1, hook: hookName(h), why: "called after a conditional early return" });
        }
      } else if (CONDITIONAL.has(stmt.kind)) {
        for (const h of hooks) {
          const { line } = sf.getLineAndCharacterOfPosition(h.getStart(sf));
          out.push({ file, line: line + 1, hook: hookName(h), why: `called inside a ${ts.SyntaxKind[stmt.kind]}` });
        }
      }
    }
    if (stmt.kind === ts.SyntaxKind.ReturnStatement) break;   // unconditional tail
    if (containsReturn(stmt)) sawConditionalReturn = true;
  }
}

function scanFile(file: string, out: Violation[]) {
  const src = readFileSync(file, "utf8");
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const rel = relative(ROOT, file);

  const visit = (node: ts.Node) => {
    let name: string | null = null;
    let body: ts.Block | undefined;

    if (ts.isFunctionDeclaration(node) && node.name) { name = node.name.text; body = node.body; }
    else if ((ts.isFunctionExpression(node) || ts.isArrowFunction(node))
             && ts.isVariableDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) {
      name = node.parent.name.text;
      body = node.body && ts.isBlock(node.body) ? node.body : undefined;
    }
    if (name && body && isComponentOrHookName(name)) scanFunctionBody(body, sf, rel, out);
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

function analyzerSection() {
  console.log("\n── B. rules-of-hooks analyzer over client/src (TS AST) ──");
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir)) {
      const p = join(dir, entry);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.tsx?$/.test(p)) files.push(p);
    }
  };
  walk(resolve(ROOT, "client/src"));

  const violations: Violation[] = [];
  for (const f of files) scanFile(f, violations);

  ok(files.length > 200, `analyzer parsed the client source tree (${files.length} files)`);

  // Self-check: the analyzer must actually detect the shape it exists to detect.
  // Without this, a broken walker would report "0 violations" forever.
  {
    const probe = `
      function Widget({ id }: { id: string }) {
        const { data, isLoading } = useQuery({ queryKey: [id] });
        if (isLoading) { return null; }
        const m = useMutation({ mutationFn: () => fetch("/x") });
        return null;
      }`;
    const sf = ts.createSourceFile("probe.tsx", probe, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const found: Violation[] = [];
    const visit = (n: ts.Node) => {
      if (ts.isFunctionDeclaration(n) && n.name && n.body) scanFunctionBody(n.body, sf, "probe.tsx", found);
      ts.forEachChild(n, visit);
    };
    visit(sf);
    ok(found.length === 1 && found[0].hook === "useMutation",
       `analyzer self-check: it flags the EXPANDED-V78-001 shape (found ${found.length}: ${found.map((f) => f.hook).join(", ") || "none"})`);
  }

  if (violations.length) {
    console.log("\n  Conditional hook calls found:");
    for (const v of violations) console.log(`    ${v.file}:${v.line}  ${v.hook}() — ${v.why}`);
  }
  ok(violations.length === 0, `no conditional hook calls anywhere in client/src (${violations.length} found)`);

  const offenseDetail = violations.filter((v) => v.file.endsWith("offense-detail.tsx"));
  ok(offenseDetail.length === 0, "offense-detail.tsx specifically is free of conditional hook calls");
}

async function main() {
  console.log("\n══ v78 offense-detail hook-order gate ══");
  await renderSection();
  analyzerSection();

  rmSync(GATE_DIR, { recursive: true, force: true });

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  v78 hook-order gate: ${passed} passed, ${failed} failed${browserNotVerified ? " — section A (browser) NOT VERIFIED" : ""}`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  if (browserNotVerified) {
    console.log("\n⚠️  No client component calls a hook conditionally; the browser render of LinkedCaseButton was NOT run here.");
    return;
  }
  console.log("\n✅ LinkedCaseButton survives the linked-case transition, and no client component calls a hook conditionally.");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
