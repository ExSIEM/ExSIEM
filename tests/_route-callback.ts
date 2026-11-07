/** ExSIEM — release regression test. */
/**
 * Run the EXACT callback a route registers, with its free identifiers bound to
 * test doubles — for gates that must exercise a handler's real control flow
 * (ordering of authorization vs. side effects) without booting registerRoutes,
 * a database or the listener.
 *
 * The callback is located by method + path literal in the route corpus
 * (server/routes.ts and server/routes/*.ts), taken as the LAST argument of the
 * registration (after every middleware), transpiled, and evaluated in a fresh
 * VM context holding only the bindings the test supplies plus a few globals. A
 * free identifier the test did not bind fails loudly with a ReferenceError, so a
 * handler that grows a new dependency cannot silently pass through a stub.
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import ts from "typescript";
import { routeSourceFiles } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Source text of the route callback registered as `<receiver>.<method>(path, …, cb)`. */
export function routeCallbackSource(method: string, path: string, receivers: string[] = ["app", "router"]): { file: string; text: string } {
  for (const rel of routeSourceFiles()) {
    const src = readFileSync(join(ROOT, rel), "utf8");
    if (!src.includes(path)) continue;
    const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true);
    let hit: string | undefined;
    const visit = (n: ts.Node) => {
      if (!hit && ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)
          && n.expression.name.text === method && receivers.includes(n.expression.expression.getText(sf))) {
        const first = n.arguments[0];
        if (first && ts.isStringLiteralLike(first) && first.text === path) {
          const last = n.arguments[n.arguments.length - 1];
          if (ts.isArrowFunction(last) || ts.isFunctionExpression(last)) hit = last.getText(sf);
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
    if (hit) return { file: rel, text: hit };
  }
  throw new Error(`route callback not found: ${method.toUpperCase()} ${path}`);
}

/** Compile that callback with `bindings` as its only free identifiers. */
export function loadRouteCallback<T extends (...a: any[]) => any>(method: string, path: string, bindings: Record<string, unknown>): T {
  const { text } = routeCallbackSource(method, path);
  const js = ts.transpileModule(`module.exports = (${text});`, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText;
  const module = { exports: undefined as unknown };
  vm.runInNewContext(js, {
    module, exports: {}, console, Buffer, URL, Date, Math, JSON, Promise, Error, Map, Set, Number, String, Array, Object, RegExp,
    setTimeout, clearTimeout, setImmediate, encodeURIComponent, decodeURIComponent, isNaN, parseInt, parseFloat,
    ...bindings,
  });
  return module.exports as T;
}

/** A minimal Express-shaped response recorder. */
export function recordingResponse() {
  const res: any = {
    statusCode: 200, headers: {} as Record<string, string>, body: undefined as unknown, sent: false,
    status(n: number) { this.statusCode = n; return this; },
    json(b: unknown) { this.body = b; this.sent = true; return this; },
    send(b: unknown) { this.body = b; this.sent = true; return this; },
    end(b?: unknown) { if (b !== undefined) this.body = b; this.sent = true; return this; },
    setHeader(k: string, v: string) { this.headers[k.toLowerCase()] = String(v); return this; },
    set(k: string | Record<string, string>, v?: string) {
      if (typeof k === "string") this.headers[k.toLowerCase()] = String(v);
      else for (const [a, b] of Object.entries(k)) this.headers[a.toLowerCase()] = String(b);
      return this;
    },
    getHeader(k: string) { return this.headers[k.toLowerCase()]; },
    type() { return this; },
  };
  return res;
}
