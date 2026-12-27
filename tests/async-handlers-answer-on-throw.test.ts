/**
 * Every async Express handler answers when it throws.
 *
 * Express 4 does not catch a rejected handler promise: an `await` that throws
 * outside a try leaves the request open until the client gives up, logs
 * nothing the operator can find, and surfaces as an unhandled rejection at
 * process level (or nowhere). The lint rule that would name this
 * (no-misused-promises) is baselined at 1,947 sites, almost all of them
 * handlers that DO wrap their body in a try; the ratchet cannot tell those
 * from the ones that do not. This walks the AST of every route registration
 * under server/ (the route corpus and every module that mounts its own
 * router) and names the handlers whose body can reject:
 *
 *   - an `await` (or `for await`) that is not inside a try block, or
 *   - a `throw` inside a catch clause with nothing above it to catch it
 *     (`if (!(e instanceof X)) throw e;` re-raises everything else).
 *
 * Synchronous-only bodies (`res.json(CONST)`, a redirect) cannot reject and
 * are not counted. The list must be empty.
 *
 * A second section applies the same walk to async event listeners
 * (`emitter.on("end", async …)`) and timer callbacks (`setInterval(async …)`):
 * nobody holds their promise, so a bare await that rejects is an unhandled
 * rejection, and when the listener is the only path to a resolve() the
 * caller hangs (ldapSync's search "end" was exactly that).
 *
 * Usage: npx tsx tests/async-handlers-answer-on-throw.test.ts
 *
 * @needs-seconds 240 — longer than a short per-file limit; the runner honours this (tools/lib/test-time-limit.cjs).
 */
import ts from "typescript";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/**
 * Every server source file, not only the route corpus: a third of the
 * registrations live in modules that mount their own router or take `app`
 * (mobileRoutes, ssoLogin, updateService, scimRoutes, …). Files that register
 * nothing contribute nothing to the walk.
 */
function serverSourceFiles(): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(join(ROOT, dir)).sort()) {
      if (name === "node_modules" || name.startsWith(".")) continue;
      const rel = `${dir}/${name}`;
      if (statSync(join(ROOT, rel)).isDirectory()) walk(rel);
      else if (name.endsWith(".ts") && !name.endsWith(".d.ts") && !name.endsWith(".test.ts")) out.push(rel);
    }
  };
  walk("server");
  return out;
}
const FILES = serverSourceFiles();

const sfCache = new Map<string, ts.SourceFile>();
function sourceFile(rel: string): ts.SourceFile | null {
  if (sfCache.has(rel)) return sfCache.get(rel)!;
  let sf: ts.SourceFile | null;
  try { sf = ts.createSourceFile(rel, readFileSync(join(ROOT, rel), "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS); } catch { sf = null; }
  sfCache.set(rel, sf);
  return sf;
}
type Fn = ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration;
/**
 * A handler passed by name (`app.get(path, isAuthenticated, handler)`): the
 * function it names, found in this file or, through a relative import, in
 * the file that exports it. Middlewares in front of a route are handlers too:
 * a rejection in isAuthenticated hangs every route behind it.
 */
function resolveIdentifier(name: string, sf: ts.SourceFile, depth = 0): { fn: Fn; rel: string } | null {
  if (depth > 3) return null;
  let found: { fn: Fn; rel: string } | null = null;
  let importFrom: string | null = null;
  let importedAs: string = name;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isFunctionDeclaration(n) && n.name?.text === name) { found = { fn: n, rel: sf.fileName }; return; }
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === name && n.initializer) {
      let init: ts.Expression = n.initializer;
      while (ts.isParenthesizedExpression(init) || ts.isAsExpression(init)) init = init.expression;
      if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) { found = { fn: init, rel: sf.fileName }; return; }
    }
    if (ts.isImportDeclaration(n) && n.importClause?.namedBindings && ts.isNamedImports(n.importClause.namedBindings) && ts.isStringLiteral(n.moduleSpecifier)) {
      for (const el of n.importClause.namedBindings.elements) {
        if (el.name.text === name) { importFrom = n.moduleSpecifier.text; importedAs = (el.propertyName ?? el.name).text; }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  if (found) return found;
  if (importFrom && (importFrom as string).startsWith(".")) {
    const base = join(dirname(sf.fileName), importFrom as string);
    for (const cand of [`${base}.ts`, `${base}/index.ts`]) {
      const target = sourceFile(cand);
      if (target) return resolveIdentifier(importedAs, target, depth + 1);
    }
  }
  return null;
}
const seenNamed = new Set<string>();
const VERBS = new Set(["get", "post", "put", "patch", "delete", "all", "use"]);
const RECEIVERS = new Set(["app", "router", "r"]);

let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

/** True when `node` is inside a try block (not its catch/finally) that sits within `fn`. */
function inTryBlock(node: ts.Node, fn: ts.Node): boolean {
  for (let p = node.parent; p && p !== fn; p = p.parent) {
    if (ts.isTryStatement(p.parent) && p === p.parent.tryBlock) return true;
    if (ts.isFunctionLike(p)) return true; // a nested function's rejection is its own concern (a .catch there is checked by the lint rule)
  }
  return false;
}
/** True when `node` is inside a catch clause that is itself inside a try block within `fn`. */
function inCoveredCatch(node: ts.Node, fn: ts.Node): boolean {
  for (let p = node.parent; p && p !== fn; p = p.parent) {
    if (ts.isCatchClause(p)) return inTryBlock(p.parent, fn);
    if (ts.isFunctionLike(p)) return true;
  }
  return false;
}

// Delegates whose callee opens with a try and answers on both paths: the await
// here cannot reject. Named, with the reason, rather than pattern-matched.
// Each entry also names the callee(s) the reason rests on; the gate checks
// below that each still opens with a try that has a catch, so an allowlist
// entry cannot outlive the fact that justified it.
const ALLOWED: Record<string, { reason: string; opensWithTry: Array<[rel: string, fn: string]> }> = {
  'server/routes.ts POST "/api/offenses/:id/export-forensic"': {
    reason: "handleForensicExportRequest (server/forensicExporter.ts) wraps its whole body in try and writes the response on both paths",
    opensWithTry: [["server/forensicExporter.ts", "handleForensicExportRequest"]],
  },
  "server/security.ts enforceTenantIsolation": {
    reason: "userMayViewTenant (server/tenantGrants.ts), hierarchyAccessFor (server/tenantHierarchy.ts) and passesIpAccessGate (server/security.ts) wrap their whole bodies in try and return a value (fail-closed: no grant / 'unavailable' grants nothing; the IP gate's documented fail-open); the dynamic imports of tenantGrants and tenantHierarchy resolve from the module cache",
    opensWithTry: [["server/tenantGrants.ts", "userMayViewTenant"], ["server/tenantHierarchy.ts", "hierarchyAccessFor"], ["server/security.ts", "passesIpAccessGate"]],
  },
};
let handlers = 0; const escapes: string[] = [];
for (const rel of FILES) {
  const src = readFileSync(join(ROOT, rel), "utf8");
  const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
        && VERBS.has(node.expression.name.text) && RECEIVERS.has(node.expression.expression.getText(sf))) {
      const first = node.arguments[0];
      const hasPath = !!first && (ts.isStringLiteralLike(first) || ts.isArrayLiteralExpression(first) || ts.isIdentifier(first) && /^[A-Z_]+$/.test(first.text));
      // A verb registration always names its path; app.use() may not (a
      // middleware on every request — where a rejection hangs everything).
      if (hasPath || node.expression.name.text === "use") {
        const pathText = hasPath ? first.getText(sf) : "(every request)";
        for (const arg of node.arguments.slice(hasPath ? 1 : 0)) {
          let a: Fn; let fnRel = rel; let fnSf = sf;
          if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) a = arg;
          else if (ts.isIdentifier(arg)) {
            const r = resolveIdentifier(arg.text, sf);
            if (!r) continue;
            const key = `${r.rel}:${r.fn.pos}`;
            if (seenNamed.has(key)) continue; // one middleware, many routes: examine it once
            seenNamed.add(key);
            a = r.fn; fnRel = r.rel; fnSf = r.fn.getSourceFile();
          } else continue;
          if (!a.modifiers?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword)) continue;
          if (!a.body) continue;
          handlers++;
          const where = ts.isIdentifier(arg)
            ? `${fnRel}:${fnSf.getLineAndCharacterOfPosition(a.getStart(fnSf)).line + 1}  ${arg.text} (named handler, first used by ${rel}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1} ${node.expression.name.text.toUpperCase()} ${pathText.slice(0, 50)})`
            : `${rel}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}  ${node.expression.name.text.toUpperCase()} ${pathText.slice(0, 50)}`;
          const reasons: string[] = [];
          const walk = (n: ts.Node) => {
            if (n !== a && ts.isFunctionLike(n)) return;                       // nested functions: their own concern
            // `await x.catch(...)` cannot reject: the operand settles itself.
            const settled = (e: ts.Expression) => ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === "catch";
            if (ts.isAwaitExpression(n) && !settled(n.expression) && !inTryBlock(n, a)) reasons.push(`await outside try at line ${fnSf.getLineAndCharacterOfPosition(n.getStart(fnSf)).line + 1}`);
            if (ts.isForOfStatement(n) && n.awaitModifier && !inTryBlock(n, a)) reasons.push(`for await outside try at line ${fnSf.getLineAndCharacterOfPosition(n.getStart(fnSf)).line + 1}`);
            if (ts.isThrowStatement(n)) {
              let inCatch = false;
              for (let p = n.parent; p && p !== a; p = p.parent) { if (ts.isCatchClause(p)) { inCatch = true; break; } if (ts.isFunctionLike(p)) break; }
              if (inCatch && !inCoveredCatch(n, a)) reasons.push(`throw inside a catch with nothing above it at line ${fnSf.getLineAndCharacterOfPosition(n.getStart(fnSf)).line + 1}`);
            }
            ts.forEachChild(n, walk);
          };
          walk(a.body);
          const key = ts.isIdentifier(arg) ? `${fnRel} ${arg.text}` : `${rel} ${node.expression.name.text.toUpperCase()} ${pathText}`;
          if (reasons.length && ALLOWED[key]) { console.log(`  · allowed: ${key} — ${ALLOWED[key].reason}`); continue; }
          if (reasons.length) escapes.push(`${where}\n        ${[...new Set(reasons)].join("\n        ")}`);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

// ── Async event listeners and timer callbacks ─────────────────────────────
// `emitter.on("end", async () => { await … })` and `setInterval(async …)`:
// nobody holds the returned promise, so a bare await that rejects is an
// unhandled rejection (logged at process level, invisible to the caller). When
// the listener is the only path to a resolve() — ldapSync's search "end" was —
// the promise the caller awaits never settles and the request hangs.
const LISTENER = /^(on|once|addListener|prependListener)$/;
const TIMERS = new Set(["setInterval", "setTimeout", "setImmediate"]);
let listeners = 0; const listenerEscapes: string[] = [];
for (const rel of FILES) {
  const sf = sourceFile(rel); if (!sf) continue;
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      let kind: string | null = null;
      if (ts.isPropertyAccessExpression(node.expression) && LISTENER.test(node.expression.name.text) && node.arguments.length >= 2 && ts.isStringLiteralLike(node.arguments[0])) kind = `.${node.expression.name.text}(${node.arguments[0].getText(sf)})`;
      else if (ts.isIdentifier(node.expression) && TIMERS.has(node.expression.text)) kind = node.expression.text;
      if (kind) {
        for (const a of node.arguments) {
          if (!(ts.isArrowFunction(a) || ts.isFunctionExpression(a))) continue;
          if (!a.modifiers?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword)) continue;
          listeners++;
          const reasons: string[] = [];
          const walk = (n: ts.Node) => {
            if (n !== a && ts.isFunctionLike(n)) return;
            const settled = (e: ts.Expression) => ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === "catch";
            if (ts.isAwaitExpression(n) && !settled(n.expression) && !inTryBlock(n, a)) reasons.push(`await outside try at line ${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`);
            if (ts.isForOfStatement(n) && n.awaitModifier && !inTryBlock(n, a)) reasons.push(`for await outside try at line ${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`);
            ts.forEachChild(n, walk);
          };
          walk(a.body);
          if (reasons.length) listenerEscapes.push(`${rel}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}  ${kind}\n        ${[...new Set(reasons)].join("\n        ")}`);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}
ok(listeners >= 5, `the walk found the async listeners and timer callbacks (${listeners})`);
ok(listenerEscapes.length === 0, `every async listener/timer callback settles its own awaits — ${listenerEscapes.length} can reject unhandled${listenerEscapes.length ? ":\n    " + listenerEscapes.join("\n    ") : ""}`);

// The allowlist's reasons, checked: every callee an entry rests on still opens
// with `try { … } catch`, so a refactor that drops the try turns the entry red.
for (const [key, { opensWithTry }] of Object.entries(ALLOWED)) {
  for (const [rel, name] of opensWithTry) {
    const sf = sourceFile(rel);
    const r = sf ? resolveIdentifier(name, sf) : null;
    const body = r?.fn.body;
    const first = body && ts.isBlock(body) ? body.statements[0] : undefined;
    ok(!!first && ts.isTryStatement(first) && !!first.catchClause, `allowlist reason holds: ${name} (${rel}) opens with try/catch — for ${key}`);
  }
}

console.log(`\n── ${handlers} async handlers across ${FILES.length} server files ──`);
ok(handlers > 1000, `the walk found the handlers (${handlers})`);
ok(escapes.length === 0, `every async handler answers when it throws — ${escapes.length} can leave the request hanging${escapes.length ? ":\n    " + escapes.join("\n    ") : ""}`);

console.log(`\n  Async handlers answer on throw: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n  - " + fails.map((f) => f.split("\n")[0]).join("\n  - ")); process.exit(1); }
