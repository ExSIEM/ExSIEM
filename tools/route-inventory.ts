/**
 * The ORDERED route table this server registers, as ground truth.
 *
 * WHY THIS EXISTS. server/routes.ts is 26,000 lines and registers 572 routes
 * inline. Splitting it into modules is a mechanical refactor with one silent
 * failure mode that no existing gate catches: EXPRESS MATCHES IN REGISTRATION
 * ORDER. Move `/api/foo/export` after `/api/foo/:id` and the export endpoint
 * stops existing — `:id` swallows it — with no error, no type failure, and a
 * 200 response carrying the wrong handler's answer. Losing a route outright is
 * caught by client-routes-resolve and api-surface; REORDERING one is not.
 *
 * So the refactor gets a before-image. This walks Express's own router stack —
 * the real thing the server will match against, not a regex over source — and
 * emits every layer in order with its path, methods and middleware chain. The
 * chain is what pins `isAuthenticated`, `enforceTenantIsolation` and the rate
 * limiters onto the routes that had them: a route that keeps its path but loses
 * its guard is the other way this refactor could go wrong.
 *
 * `registerRoutes(app)` is called against a BARE express app rather than a
 * booted server: it takes under a second, touches no listener, and gives the
 * identical stack the real boot builds.
 *
 *   npx tsx tools/route-inventory.ts            # print the inventory
 *   npx tsx tools/route-inventory.ts --write    # record it as the fixture
 *
 * The fixture is a snapshot, so it CAN drift out of honesty if regenerated
 * carelessly. `--write` is therefore a deliberate act with a reviewable diff:
 * adding a route shows up as one added line, and a refactor that preserves
 * behaviour shows up as no diff at all.
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const INVENTORY_PATH = join(ROOT, "tests", "fixtures", "route-inventory.json");

export interface RouteEntry {
  i: number;                 // position in the stack — the whole point
  kind: "route" | "mount";
  methods?: string[];        // routes only
  path: string;
  chain?: string[];          // middleware/handler names, in order
}

/** Normalise a mount's regexp back to something a human can read and diff. */
function mountPath(layer: any): string {
  if (typeof layer.path === "string" && layer.path) return layer.path;
  const src = String(layer.regexp ?? "");
  if (src === "/^\\/?(?=\\/|$)/i") return "/";
  // Express compiles `app.use("/x/y", …)` to /^\/x\/y\/?(?=\/|$)/i
  const m = /^\/\^\\\/(.*?)\\\/\?\(\?=/.exec(src);
  if (m) return "/" + m[1].replace(/\\\//g, "/").replace(/\\\./g, ".");
  return src;
}

export async function collectRouteInventory(): Promise<RouteEntry[]> {
  const app = express();
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const stack: any[] = (app as any)._router?.stack ?? [];
  const out: RouteEntry[] = [];
  stack.forEach((layer, i) => {
    if (layer.route) {
      const methods = Object.keys(layer.route.methods)
        .filter((m) => layer.route.methods[m])
        .map((m) => m.toUpperCase())
        .sort();
      const chain = (layer.route.stack ?? []).map((s: any) => s.name || "<anonymous>");
      // A route may be registered under SEVERAL paths at once —
      // `app.get(["/api/system-status", "/api/system/status"], …)`, of which
      // this server has twelve. Expanding them into one entry per path is what
      // makes an alias visible in the diff and analysable for shadowing; a
      // single entry holding an array would hide an alias being dropped.
      const paths: unknown[] = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
      for (const path of paths) {
        out.push({ i, kind: "route", methods, path: typeof path === "string" ? path : String(path), chain });
      }
    } else {
      out.push({ i, kind: "mount", path: mountPath(layer), chain: [layer.name || "<anonymous>"] });
    }
  });
  return out;
}

/** A stable one-line form per entry, so a diff reads like a diff. */
export function toLines(inv: RouteEntry[]): string[] {
  return inv.map((e) => e.kind === "route"
    ? `${String(e.i).padStart(4, "0")} ${e.methods!.join(",")} ${e.path} [${e.chain!.join(" → ")}]`
    : `${String(e.i).padStart(4, "0")} USE ${e.path} [${e.chain![0]}]`);
}

if (process.argv[1] && process.argv[1].endsWith("route-inventory.ts")) {
  const inv = await collectRouteInventory();
  const lines = toLines(inv);
  if (process.argv.includes("--write")) {
    writeFileSync(INVENTORY_PATH, JSON.stringify({
      note: "Ground truth for tests/route-inventory-stable.test.ts. Regenerate ONLY with `npx tsx tools/route-inventory.ts --write`, and read the diff: a behaviour-preserving refactor produces none.",
      count: inv.length,
      routes: inv.filter((e) => e.kind === "route").length,
      lines,
    }, null, 2) + "\n");
    console.log(`✅ wrote ${INVENTORY_PATH}: ${lines.length} layers, ${inv.filter((e) => e.kind === "route").length} routes`);
  } else {
    for (const l of lines) console.log(l);
    console.error(`\n${lines.length} layers, ${inv.filter((e) => e.kind === "route").length} routes`);
  }
  process.exit(0);
}
