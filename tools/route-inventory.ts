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
 * WHAT THIS STILL CANNOT SEE, stated rather than left to be discovered:
 *
 *   - `/api/detection-coverage/*`. server/routes.ts forwards to that router from
 *     inside a closure — deliberately, because the router does a blanket
 *     `router.use(isAuthenticated)` and mounting it bare at "/api" put a session
 *     gate in front of every later /api route, including token-authenticated
 *     ingest. A router held in a closure has no layer to walk, so its 8 routes
 *     are absent here. Any stack walk has this blind spot; the alternative is a
 *     regex over source, which over-reports.
 *   - `/api/login`, `/api/callback`, `/api/logout`. setupAuth registers these
 *     only when OIDC SSO is configured, so a default install genuinely does not
 *     serve them and they are correctly absent.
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

/**
 * The route-registering calls server/index.ts makes, IN ITS ORDER, either side
 * of registerRoutes(). Kept here as data so the walk can replay them.
 *
 * registerRoutes() is not the whole server. Sixteen more modules register
 * routes directly on the app from index.ts after it — cases, netflow, threat
 * hunting, federated search, the SOC gamification surface — and eight before
 * it, deliberately, so their unauthenticated endpoints are not shadowed by the
 * `app.use('/api', isAuthenticated)` inside it. Collecting only registerRoutes
 * therefore missed 126 endpoints that the running server serves, and missed
 * them in a way that MATTERS for this fixture in particular: order is the whole
 * point here, and a module registered after registerRoutes sits after every
 * `/api/:param` route in it.
 *
 * tests/route-inventory-stable.test.ts pins this list against index.ts, so a
 * registrar added to boot and not to this list fails rather than silently
 * shrinking the table.
 */
export const BOOT_REGISTRARS = {
  /** Registered BEFORE registerRoutes — their order relative to it is load-bearing. */
  before: [
    ["registerUpdateRoutes", "../server/updateService"],
    ["registerPushRoutes", "../server/pushRoutes"],
    ["registerLicenseRoutes", "../server/licenseRoutes"],
    ["registerSupportRoutes", "../server/supportRoutes"],
    ["mountHoneypotDispatcher", "../server/deceptionEngine"],
    ["registerTicketWebhookRoute", "../server/ticketSync"],
    ["registerDetectionContentRoutes", "../server/detectionContentRoutes"],
    ["registerConfigGitBackupRoutes", "../server/configGitBackupRoutes"],
    ["registerNodeRegistryRoutes", "../server/nodeRegistry"],
  ] as [string, string][],
  /** Registered AFTER it. */
  after: [
    ["registerCaseRoutes", "../server/caseRoutes"],
    ["registerUserNotificationRoutes", "../server/userNotifications"],
    ["registerOsvMirrorRoutes", "../server/osvMirrorRoutes"],
    ["registerReadinessRoutes", "../server/readinessRoutes"],
    ["registerNetflowRoutes", "../server/netflowRoutes"],
    ["registerDeceptionRoutes", "../server/deceptionRoutes"],
    ["registerAgentTripwireRoutes", "../server/agentTripwireRoutes"],
    ["registerAgentInventoryRoutes", "../server/agentInventoryRoutes"],
    ["registerContainmentImpactRoutes", "../server/containmentImpactRoutes"],
    ["registerAttackReplayRoutes", "../server/attackReplayRoutes"],
    ["registerAssuranceRoutes", "../server/assuranceRoutes"],
    ["registerFederatedRoutes", "../server/federatedSearch"],
    ["registerThreatHuntingRoutes", "../server/threatHuntingRoutes"],
    ["registerOffenseLogLinkRoutes", "../server/offenseLogLinkRoutes"],
    ["registerBreachCalculatorRoutes", "../server/breachCalculator"],
    ["registerHuntWorkbenchRoutes", "../server/huntWorkbenchRoutes"],
    ["registerSOCGamificationRoutes", "../server/socGamificationRoutes"],
    ["registerCommunityRoutes", "../server/communityRoutes"],
    ["registerMitreCoverageRoutes", "../server/mitreCoverageRoutes"],
    ["registerExecutiveRiskRoutes", "../server/executiveRiskRoutes"],
    ["registerSupplyChainRoutes", "../server/supplyChainRoutes"],
    ["registerZeroTrustRoutes", "../server/zeroTrustRoutes"],
    ["registerAIPoolRoutes", "../server/aiEndpointPool"],
    ["registerFleetRoutes", "../server/fleetRoutes"],
    ["registerExNormRoutes", "../server/routes/exnorm"],
    ["registerSearchSuggestionRoutes", "../server/routes/searchSuggestions"],
    ["registerTenantHierarchyRoutes", "../server/routes/tenantHierarchy"],
  ] as [string, string][],
};

/**
 * initDeceptionEngine is deliberately absent: index.ts calls it unawaited and it
 * registers nothing statically — it loads honeypot definitions from the database
 * into the map mountHoneypotDispatcher already consults.
 */
async function applyRegistrars(app: any, list: [string, string][], extras: any[]): Promise<string[]> {
  const failed: string[] = [];
  for (const [name, mod] of list) {
    try {
      const m: any = await import(mod);
      const fn = m[name];
      if (typeof fn !== "function") { failed.push(`${name}: not exported by ${mod}`); continue; }
      // registerNetflowRoutes(app, isAuthenticated, enforceTenantIsolation, apiLimiter)
      await fn(app, ...(fn.length > 1 ? extras : []));
    } catch (e: any) {
      failed.push(`${name}: ${e?.message ?? String(e)}`);
    }
  }
  return failed;
}

export async function collectRouteInventory(): Promise<RouteEntry[]> {
  const app = express();
  const { registerRoutes } = await import("../server/routes");
  const { isAuthenticated } = await import("../server/auth");
  const { apiLimiter, enforceTenantIsolation } = await import("../server/security");
  const extras = [isAuthenticated, enforceTenantIsolation, apiLimiter];

  const failures = [
    ...await applyRegistrars(app, BOOT_REGISTRARS.before, extras),
  ];
  await registerRoutes(app as any);
  failures.push(...await applyRegistrars(app, BOOT_REGISTRARS.after, extras));
  // Loudly, never silently: a registrar that did not run means routes missing
  // from a table whose whole job is to be complete.
  if (failures.length) {
    console.error(`[route-inventory] ${failures.length} boot registrar(s) did not run — the table below is INCOMPLETE:`);
    for (const f of failures) console.error(`  ✗ ${f}`);
  }

  const out: RouteEntry[] = [];
  let i = 0;

  // DESCEND INTO MOUNTED ROUTERS, or this table is a third shorter than the
  // server it claims to describe.
  //
  // `app.use("/api/siem", productionSiemRoutes)` is ONE layer at the top level.
  // Walking only that level recorded it as a single `USE /api/siem [router]`
  // line and never looked inside, so every route the router registers was
  // invisible: 676 routes recorded against 1,001 the server actually serves.
  // Roughly a third of the API surface therefore had none of the protections
  // this fixture exists to provide — not the added/removed check, not the
  // ordering check, not the lost-a-guard check, and not the shadowing check —
  // while the file's name and the gate's name both implied full coverage.
  //
  // Found by comparing this tool's count against the API documentation
  // generator's, which disagreed by hundreds and had never been reconciled.
  //
  // Order is preserved across the descent: a mounted router matches in the
  // position its mount occupies, and its own routes match in their internal
  // order, which is exactly the sequence this walk emits.
  const walk = (stack: any[], prefix: string): void => {
    for (const layer of stack) {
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
          const p = typeof path === "string" ? path : String(path);
          out.push({ i, kind: "route", methods, path: joinPath(prefix, p), chain });
        }
        i++;
      } else if (layer.handle && Array.isArray(layer.handle.stack)) {
        // A mounted Router: record the mount itself (it carries the guards the
        // mount applies to everything beneath it) and then its contents.
        const mp = mountPath(layer);
        out.push({ i, kind: "mount", path: joinPath(prefix, mp), chain: [layer.name || "<anonymous>"] });
        i++;
        walk(layer.handle.stack, mp === "/" ? prefix : joinPath(prefix, mp));
      } else {
        out.push({ i, kind: "mount", path: joinPath(prefix, mountPath(layer)), chain: [layer.name || "<anonymous>"] });
        i++;
      }
    }
  };
  walk((app as any)._router?.stack ?? [], "");
  return out;
}

/** Mount prefix + route path, without doubling or dropping the separator. */
function joinPath(prefix: string, path: string): string {
  if (!prefix || prefix === "/") return path || "/";
  if (!path || path === "/") return prefix;
  return `${prefix.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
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
