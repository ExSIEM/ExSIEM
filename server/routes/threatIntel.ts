/**
 * Threat intelligence — feed status and indicator lookups. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireContentDev } from "../rbac";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { addFeed as tiAddFeed, getFeedStats, getFeeds as tiGetFeeds, removeFeed as tiRemoveFeed, runThreatIntelCycle } from "../threatIntelHub";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:threat-intel");

export function registerThreatIntelRoutes(app: Express): void {
// The frontend at client/src/pages/threat-intel.tsx expects these endpoints.
// Feed registry lives in threatIntelHub (in-memory, global) — adequate for
// pilot deployments; a persistent per-tenant feed table is a follow-up.

// Estate-wide feed totals — the list below caps at 500 (createdAt DESC), so
// "Total IOCs" folded over it summed only the 500 newest feeds.
app.get("/api/threat-intel/feeds/stats", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    res.json(await getFeedStats((req as any).tenantId));
  } catch (error: any) {
    routeLog.error(`Error fetching threat feed stats: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch threat feed stats" });
  }
});

app.get("/api/threat-intel/feeds", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const feeds = await tiGetFeeds((req as any).tenantId);
    // Mask api keys — they're operator credentials for paid feeds (OTX,
    // commercial MISP, etc.) and should never reach the browser. The hub
    // itself still uses the unmasked key when polling because pollFeed
    // reads from the DB directly.
    const masked = feeds.map((f: any) => ({
      ...f,
      apiKey: f.apiKey ? "***hidden***" : undefined,
    }));
    res.json(masked);
  } catch (error: any) {
    routeLog.error(`Error listing threat-intel feeds: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to list feeds" });
  }
});

app.post("/api/threat-intel/feeds", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    // Accept `format` as a UI-friendly alias for `type` (the dropdown
    // typically shows "Format: stix/csv/json"), and `feedUrl` for `url`.
    const b = req.body ?? {};
    const name = b.name;
    const type = b.type ?? b.format;
    const url = b.url ?? b.feedUrl;
    const { apiKey, isEnabled, pollIntervalMinutes } = b;
    if (!name || !type || !url) {
      return res.status(400).json({ message: "name, type (or format), and url are required" });
    }
    const ALLOWED_TYPES = new Set(["taxii", "misp", "csv", "json", "abusech", "otx", "plaintext"]);
    if (!ALLOWED_TYPES.has(type)) {
      return res.status(400).json({ message: `Unsupported feed type: ${type}` });
    }
    try { new URL(url); } catch { return res.status(400).json({ message: "Invalid url" }); }
    const interval = Number.isFinite(pollIntervalMinutes) ? Math.max(5, Math.min(1440, Number(pollIntervalMinutes))) : 60;
    const feed = await tiAddFeed((req as any).tenantId, {
      name: String(name).slice(0, 200),
      type,
      url: String(url).slice(0, 2000),
      apiKey: apiKey ? String(apiKey).slice(0, 500) : undefined,
      isEnabled: !!isEnabled,
      pollIntervalMinutes: interval,
    });
    // Mask the apiKey in the response (matches GET /api/threat-intel/feeds)
    res.status(201).json({ ...feed, apiKey: feed.apiKey ? "***hidden***" : undefined });
  } catch (error: any) {
    routeLog.error(`Error adding threat-intel feed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to add feed" });
  }
});

// The free-feed catalogue. Read-only and tenant-independent: it is a list of
// public sources, not tenant data. An operator should not have to go and find
// a reputation feed's URL, guess its format, and invent a confidence for it.
app.get("/api/threat-intel/catalogue", apiLimiter, isAuthenticated, async (_req: any, res) => {
  try {
    const { FEED_CATALOGUE } = await import("../threatFeedCatalogue");
    res.json({
      feeds: FEED_CATALOGUE,
      // Said in the payload, not only in a code comment: none of these URLs
      // was fetched from the build environment (its egress policy refuses
      // these hosts), so the UI can show what is documented rather than
      // implying a health check nobody ran.
      verificationNote: "Catalogue entries are recorded from publisher documentation and were not fetched during the build. A feed's real reachability is established by its first poll, which reports an error rather than a silent zero.",
    });
  } catch (error: any) {
    routeLog.error(`Error listing threat-intel catalogue: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to list feed catalogue" });
  }
});

// Enable one catalogue feed for this tenant by its stable key. The URL, type
// and poll interval come from the catalogue, never from the request body: a
// caller cannot use this endpoint to register an arbitrary URL under a
// trusted publisher's name and confidence.
app.post("/api/threat-intel/catalogue/:key/enable", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { catalogueFeed } = await import("../threatFeedCatalogue");
    const entry = catalogueFeed(String(req.params.key));
    if (!entry) return res.status(404).json({ message: "Unknown catalogue feed" });

    const apiKey = req.body?.apiKey ? String(req.body.apiKey).slice(0, 500) : undefined;
    if (entry.requiresKey && !apiKey) {
      return res.status(400).json({
        message: `${entry.name} requires an API key from ${entry.publisher}. Add one and retry.`,
        requiresKey: true,
      });
    }

    const feed = await tiAddFeed((req as any).tenantId, {
      name: entry.name,
      type: entry.type,
      url: entry.url,
      apiKey,
      isEnabled: true,
      pollIntervalMinutes: 60,
    });
    res.status(201).json({
      ...feed,
      apiKey: feed.apiKey ? "***hidden***" : undefined,
      publisher: entry.publisher,
      licence: entry.licence,
      confidence: entry.confidence,
      notes: entry.notes,
    });
  } catch (error: any) {
    routeLog.error(`Error enabling catalogue feed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to enable feed" });
  }
});

app.delete("/api/threat-intel/feeds/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const removed = await tiRemoveFeed((req as any).tenantId, String(req.params.id));
    if (!removed) return res.status(404).json({ message: "Feed not found" });
    res.json({ message: "Feed removed" });
  } catch (error: any) {
    routeLog.error(`Error removing threat-intel feed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to remove feed" });
  }
});

app.post("/api/threat-intel/poll", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    // Scope the poll cycle to the calling tenant — global polls are reserved
    // for the background scheduler.
    // force: an operator clicking "Poll All Feeds" means now, not "if the
    // interval has elapsed" — a manual poll right after the scheduler used to
    // poll nothing and answer { feeds: 0 }.
    const result = await runThreatIntelCycle((req as any).tenantId, { force: true });
    res.json(result);
  } catch (error: any) {
    routeLog.error(`Error polling threat-intel feeds: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to poll feeds" });
  }
});
}
