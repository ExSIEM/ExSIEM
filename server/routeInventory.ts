/**
 * Route inventory — walks the live Express router stack and returns every
 * registered HTTP route (method + full path), including routes inside mounted
 * sub-routers. This is the ground truth for the self-describing API endpoint
 * (`GET /api/meta/routes`) and the OpenAPI generator (scripts/generate-openapi.ts),
 * so the documentation can never drift from what the server actually serves.
 *
 * Express 4 stores mounted sub-routers as layers with a `handle.stack` and a
 * `regexp` describing the mount prefix; direct routes carry the full path on
 * `route.path`. We recurse, decoding each mount prefix back to a path string.
 *
 * #StumpIndustriesLLC;)
 */
import type { Express } from "express";
import { isDecoyPath } from "./deceptionEngine";
import { detectionCoverageRouter } from "./detectionCoverage";

export interface RouteInfo {
  method: string;
  path: string;
}

/** Decode a sub-router mount layer's regexp back to its path prefix. */
function decodeMountPath(layer: any): string {
  const re = layer?.regexp;
  if (!re) return "";
  if (re.fast_slash) return ""; // mounted at '/'
  // e.g. source = "^\\/api\\/siem\\/?(?=\\/|$)" → "/api/siem"
  let src: string = re.source;
  src = src
    .replace(/^\^/, "")
    .replace(/\\\/\?\(\?=\\\/\|\$\)$/, "") // trailing "\/?(?=\/|$)"
    .replace(/\(\?=\\\/\|\$\)$/, "")
    .replace(/\\\/\?$/, "")
    .replace(/\$$/, "")
    .replace(/\\\//g, "/");
  return src;
}

function walk(layers: any[], prefix: string, out: RouteInfo[], seen: Set<string>): void {
  for (const layer of layers || []) {
    if (layer.route) {
      // A route can be registered with multiple paths at once —
      // app.get(["/a", "/b"], …) — in which case route.path is an array.
      // Emit one entry per path (coercing the array to a string would produce
      // a bogus comma-joined path that 404s).
      const rawPaths = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
      const methods = Object.keys(layer.route.methods || {})
        .filter((m) => layer.route.methods[m] && m !== "_all")
        .map((m) => m.toUpperCase());
      for (const rp of rawPaths) {
        // Normalize away a trailing slash (router.get("/") under a mount would
        // otherwise print as "<prefix>/" while every consumer writes "<prefix>";
        // Express serves both spellings, so the inventory keeps the canonical one).
        let path = (prefix + String(rp)).replace(/\/{2,}/g, "/") || "/";
        if (path.length > 1 && path.endsWith("/")) path = path.slice(0, -1);
        for (const method of methods) {
          const key = `${method} ${path}`;
          if (!seen.has(key)) { seen.add(key); out.push({ method, path }); }
        }
      }
    } else if (layer.name === "router" && layer.handle?.stack) {
      const mount = decodeMountPath(layer);
      walk(layer.handle.stack, prefix + mount, out, seen);
    }
  }
}

/** Every registered route on the app, sorted by path then method. */
export function listRoutes(app: Express): RouteInfo[] {
  const out: RouteInfo[] = [];
  const seen = new Set<string>();
  const stack = (app as any)._router?.stack ?? (app as any).router?.stack ?? [];
  walk(stack, "", out, seen);
  // The detection-coverage router is served through a plain forwarding
  // middleware (see its mount in routes.ts — its blanket auth must not gate all
  // of /api), so the app-stack walk above cannot see it. Walk its own stack
  // directly so /api/detection-coverage/* appears in the inventory it belongs in.
  walk((detectionCoverageRouter as any)?.stack ?? [], "/api", out, seen);
  // Never expose deception decoys (honeypots) in the inventory or generated docs —
  // disclosing a trap defeats it.
  const visible = out.filter((r) => !isDecoyPath(r.path));
  visible.sort((a, b) => (a.path === b.path ? a.method.localeCompare(b.method) : a.path.localeCompare(b.path)));
  return visible;
}
