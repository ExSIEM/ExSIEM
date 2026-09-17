/**
 * The route corpus, for tests that pin route-handler source.
 *
 * server/routes.ts is being split into server/routes/*.ts a domain at a time.
 * A pin that reads routes.ts alone goes silently red the moment its handler
 * moves — 22 tests did, across six CI jobs, and nobody noticed because the
 * jobs were already red. Read the whole corpus instead: a handler's text is
 * the same wherever it lives.
 *
 * Two things a merged corpus changes, and a converted test must keep in mind:
 *   • occurrence COUNTS now span every route module, including ones that were
 *     never part of routes.ts (productionSiem, socOperations, featureRoutes…);
 *   • a NEGATIVE pin ("routes.ts must not contain X") now asserts it about all
 *     of them, which is usually what was meant.
 */
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Every route module, in a stable order, as one string. */
export function routeSourceFiles(): string[] {
  return ["server/routes.ts",
    ...readdirSync(join(ROOT, "server", "routes")).filter((f) => f.endsWith(".ts")).sort().map((f) => "server/routes/" + f)];
}

let _cache: string | null = null;
export function readRouteSource(): string {
  return (_cache ??= routeSourceFiles().map((p) => readFileSync(join(ROOT, p), "utf8")).join("\n"));
}
