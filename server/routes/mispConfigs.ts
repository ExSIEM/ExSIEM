/**
 * MISP configurations — connections to MISP threat-sharing instances. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 *
 * testMispConnection and syncFromMisp move with the routes: they are the only
 * callers, and a sync helper stranded from its endpoint helps nobody.
 */
import type { Express } from "express";
import { maskedFieldError } from "../lib/secretMask";
import { isAuthenticated } from "../auth";
import { db } from "../db";
import { safeDate } from "../lib/dates";
import { MispService } from "../mispService";
import { requireContentDev } from "../rbac";
import { isAllowedFetchUrl } from "../routes/shared";
import { SecurityEvents, apiLimiter, assertTenantAccess, auditLog, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { insertMispConfigurationSchema, iocEntries as iocEntriesTable } from "@shared/schema";
import { invalidateIocList } from "../iocListCache";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:misp-configs");

// Sync IOCs from MISP
async function syncFromMisp(config: any, tenantId: string, userId: string) {
  try {
    const mispService = new MispService(config);
    
    // Fetch attributes from MISP based on configuration
    const attributes = await mispService.searchAttributes({
      limit: 1000,
      to_ids: true, // Only fetch attributes marked for IDS
      published: true, // Only fetch from published events
      last: '7d' // Last 7 days by default
    });

    // Store IOCs in database
    let syncedCount = 0;
    let skippedCount = 0;
    let unsupportedCount = 0;
    const errors: string[] = [];
    const unsupportedTypes = new Set<string>();

    // Load existing IOCs once — avoids N DB round-trips inside the loop
    const existingIocs = await storage.getIocEntries(tenantId);
    const existingIocSet = new Set(existingIocs.map((e: any) => `${e.type}:${e.value}`));

    // Build insert rows in-memory (no DB calls per attribute)
    const newIocRows: any[] = [];
    for (const attribute of attributes) {
      const iocData = MispService.mispAttributeToIoc(attribute, tenantId, userId);
      if (!iocData) {
        unsupportedCount++;
        unsupportedTypes.add(attribute.type);
        routeLog.warn(`Skipped unsupported MISP attribute type: ${attribute.type} (value: ${attribute.value})`);
        continue;
      }
      const iocKey = `${iocData.type}:${iocData.value}`;
      if (existingIocSet.has(iocKey)) {
        skippedCount++;
        continue;
      }
      existingIocSet.add(iocKey); // prevent within-batch duplicates
      newIocRows.push({ ...iocData, lastSeen: safeDate(iocData.lastSeen), firstSeen: safeDate(iocData.firstSeen) });
    }

    // Single batch insert for all new IOCs (N inserts → 1)
    if (newIocRows.length > 0) {
      try {
        const CHUNK = 500;
        for (let i = 0; i < newIocRows.length; i += CHUNK) {
          const result = await db.insert(iocEntriesTable).values(newIocRows.slice(i, i + CHUNK)).onConflictDoNothing();
          syncedCount += Number((result as any).rowCount ?? newIocRows.slice(i, i + CHUNK).length);
        }
      } catch (error: any) {
        errors.push(`Batch IOC insert failed: ${error instanceof Error ? error.message : String(error)}`);
      }
      invalidateIocList(tenantId); // the Threat Intel page refetches the list right after "sync successful"
    }

    // Update last sync time
    await storage.updateMispConfiguration(config.id, { 
      lastSync: new Date() 
    });

    // A batch insert that failed is not a success: say so, with what did land.
    return {
      success: errors.length === 0,
      partial: errors.length > 0 && syncedCount > 0,
      message: `${errors.length ? "Partially synced" : "Successfully synced"} ${syncedCount} IOCs from MISP (${skippedCount} duplicates, ${unsupportedCount} unsupported types${errors.length ? `, ${errors.length} batch errors` : ""})`,
      syncedCount,
      skippedCount,
      unsupportedCount,
      unsupportedTypes: Array.from(unsupportedTypes),
      totalFetched: attributes.length,
      errors: errors.length > 0 ? errors.slice(0, 5) : undefined, // Return first 5 errors
      lastSync: new Date().toISOString()
    };
  } catch (error: any) {
    routeLog.error(`MISP sync failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return {
      success: false,
      message: "Failed to sync from MISP",
      syncedCount: 0,
    };
  }
}

// Test MISP connection
async function testMispConnection(config: any) {
  const mispService = new MispService(config);
  return await mispService.testConnection();
}

export function registerMispConfigRoutes(app: Express): void {
app.get("/api/misp-configs", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const configs = await storage.getMispConfigurations(tenantId);
    // Hide API keys in response for security
    const safeConfigs = configs.map((config: any) => ({
      ...config,
      apiKey: "***hidden***"
    }));
    res.json(safeConfigs);
  } catch (error: any) {
    routeLog.error(`Error fetching MISP configurations: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch MISP configurations" });
  }
});

app.post("/api/misp-configs", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    // `description` now has a backing column — persist it (it was silently
    // dropped here while the UI both wrote and rendered it, so the field always
    // round-tripped empty). isActive is the client's alias for isEnabled.
    const { isActive, ...bodyRest } = req.body;
    // The PUT below treats "***hidden***" as "key unchanged" (newKeySupplied).
    // A create has no stored key, so the placeholder would be encrypted and kept
    // AS the MISP API key: every sync and test then authenticates with the mask.
    const maskedCreate = maskedFieldError(bodyRest, ["apiKey"]);
    if (maskedCreate) return res.status(400).json({ message: maskedCreate });
    const configData = {
      ...bodyRest,
      // Accept `baseUrl` as alias for `url` (MISP web UI calls it base URL)
      url: bodyRest.url ?? bodyRest.baseUrl ?? bodyRest.endpoint,
      isEnabled: isActive ?? bodyRest.isEnabled ?? true,
      tenantId: (req as any).tenantId,
      createdBy: (req as any).user?.claims?.sub || (req as any).user?.id
    };

    const result = insertMispConfigurationSchema.safeParse(configData);
    if (!result.success) {
      return res.status(400).json({ message: "Invalid MISP configuration data", errors: result.error });
    }

    // MISP is the URL the sync/test/search paths fetch server-side. The
    // MispService already refuses a private/loopback/metadata host at fetch
    // time, so such a config could be saved but never worked — every sync
    // failed with an opaque error. Every sibling config route (webhooks, OTLP,
    // EDR, HEC, storage) rejects the bad URL at write time; MISP was the one
    // that didn't. Use the SAME lexical guard the EDR route uses
    // (isAllowedFetchUrl → isPrivateHost) rather than the DNS-resolving
    // isPublicFetchUrlSafe: write-time validation must not reject a legitimate
    // MISP host that simply isn't resolvable from here at save time. The
    // DNS-rebinding-resistant resolve check stays where it belongs — at fetch.
    if (result.data.url && !isAllowedFetchUrl(String(result.data.url))) {
      return res.status(400).json({ message: "MISP url must be a public HTTP(S) endpoint (private, loopback, and cloud-metadata addresses are blocked)" });
    }

    const config = await storage.createMispConfiguration(result.data);
    auditLog(SecurityEvents.CONFIG_CHANGED, { mispConfigId: config.id, name: config.name }, req);
    
    // Hide API key in response
    const safeConfig = { ...config, apiKey: "***hidden***" };
    res.status(201).json(safeConfig);
  } catch (error: any) {
    routeLog.error(`Error creating MISP configuration: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to create MISP configuration" });
  }
});

// Single-item GET (API_GAPS backlog closure). apiKey is masked exactly as the
// list route does, so the response never carries the plaintext MISP key.
app.get("/api/misp-configs/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const config: any = await storage.getMispConfiguration(req.params.id);
    if (!config) return res.status(404).json({ message: "MISP configuration not found" });
    if (!assertTenantAccess(req, res, config.tenantId, "Configuration")) return;
    res.json({ ...config, apiKey: "***hidden***" });
  } catch (error: any) {
    routeLog.error(`Error fetching MISP configuration: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch MISP configuration" });
  }
});

app.patch("/api/misp-configs/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;

    // Check if config exists and belongs to tenant
    const existingConfig = await storage.getMispConfiguration(id);
    if (!existingConfig) return res.status(404).json({ message: "MISP configuration not found" });
    if (!assertTenantAccess(req, res, (existingConfig as any).tenantId, "Configuration")) return;

    // Whitelist mutable fields — prevent tenantId/createdBy/id injection
    const { name, description, url, apiKey, isEnabled, syncDirection, syncInterval } = req.body;
    const updateData: Record<string, any> = {};
    if (name         !== undefined) updateData.name         = name;
    if (description  !== undefined) updateData.description  = description;
    let urlChanged = false;
    if (url          !== undefined) {
      // Same write-time SSRF guard as create (lexical isAllowedFetchUrl) — the
      // MispService refuses a private/loopback/metadata host at fetch time, so
      // storing one here only yields a config whose every sync fails opaquely.
      if (url && !isAllowedFetchUrl(String(url))) {
        return res.status(400).json({ message: "MISP url must be a public HTTP(S) endpoint (private, loopback, and cloud-metadata addresses are blocked)" });
      }
      updateData.url = url;
      urlChanged = String(url) !== String((existingConfig as any).url ?? "");
    }
    // GET masks apiKey as "***hidden***"; a UI that round-trips the whole
    // config back would otherwise write that placeholder over the real
    // key and break MISP auth. Only accept a genuine new key. (Matches the
    // webhook / notification-channel PATCH handlers.)
    const newKeySupplied = apiKey !== undefined && apiKey !== "***hidden***";
    if (newKeySupplied) updateData.apiKey = apiKey;
    // A stored key never follows a NEW host. This route is content_developer,
    // and /:id/test and /:id/sync send `Authorization: <apiKey>` to whatever
    // url is stored — so "PATCH url only, then test" read the admin-entered
    // MISP key off the attacker's server log. Repointing without supplying a
    // key clears the key; the editor re-enters it for the new host.
    if (urlChanged && !newKeySupplied && (existingConfig as any).apiKey) {
      updateData.apiKey = null;
    }
    if (isEnabled    !== undefined) updateData.isEnabled    = isEnabled;
    // Validate the enum/numeric fields like create does (insertMispConfigurationSchema
    // rejects both on POST). syncDirection is a text-enum column with no DB CHECK,
    // so PATCH {syncDirection:"sideways"} persisted an off-enum value — and
    // MispService switches on it, so no branch matches and every sync silently
    // no-ops. syncInterval is the polling period in seconds; an unvalidated value
    // reached the integer column as a raw DB error (or a non-positive interval
    // that would hammer the MISP server). Guard both here.
    if (syncDirection !== undefined) {
      const MISP_SYNC_DIRECTIONS = ["pull", "push", "bidirectional"];
      if (!MISP_SYNC_DIRECTIONS.includes(syncDirection)) {
        return res.status(400).json({ message: `syncDirection must be one of: ${MISP_SYNC_DIRECTIONS.join(", ")}` });
      }
      updateData.syncDirection = syncDirection;
    }
    if (syncInterval !== undefined) {
      // Create validates this via zod (.int()); PATCH bypassed it, so a
      // non-integer reached the integer column as a raw DB error. Require a
      // positive integer — a clean 400 instead, and a 0/negative period (which
      // would busy-loop the poller) is rejected too.
      const n = Number(syncInterval);
      if (!Number.isInteger(n) || n < 1) {
        return res.status(400).json({ message: "syncInterval must be a positive integer number of seconds" });
      }
      updateData.syncInterval = n;
    }

    const config = await storage.updateMispConfiguration(id, updateData);
    auditLog(SecurityEvents.CONFIG_CHANGED, { mispConfigId: id, changes: Object.keys(updateData) }, req);

    // Hide API key in response
    const safeConfig = { ...config, apiKey: "***hidden***" };
    res.json(safeConfig);
  } catch (error: any) {
    routeLog.error(`Error updating MISP configuration: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to update MISP configuration" });
  }
});

app.delete("/api/misp-configs/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    
    // Check if config exists and belongs to tenant
    const existingConfig = await storage.getMispConfiguration(id);
    if (!existingConfig) return res.status(404).json({ message: "MISP configuration not found" });
    if (!assertTenantAccess(req, res, (existingConfig as any).tenantId, "Configuration")) return;
    
    await storage.deleteMispConfiguration(id, (req as any).tenantId);
    auditLog(SecurityEvents.CONFIG_CHANGED, { mispConfigId: id, action: "deleted" }, req);
    res.json({ message: "MISP configuration deleted successfully" });
  } catch (error: any) {
    routeLog.error(`Error deleting MISP configuration: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete MISP configuration" });
  }
});

// Test MISP connection
app.post("/api/misp-configs/:id/test", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    
    const config = await storage.getMispConfiguration(id);
    if (!config) return res.status(404).json({ message: "MISP configuration not found" });
    if (!assertTenantAccess(req, res, (config as any).tenantId, "Configuration")) return;
    
    // Test connection to MISP
    const testResult = await testMispConnection(config);
    // The service returns the server version under `mispVersion`, but the client's
    // success toast reads `version` — so it always rendered "version Unknown". Expose
    // both keys (keeping `mispVersion` for any existing consumer).
    res.json({ ...testResult, version: (testResult as any).version ?? (testResult as any).mispVersion });
  } catch (error: any) {
    routeLog.error(`Error testing MISP connection: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to test MISP connection" });
  }
});

// Sync IOCs from MISP
app.post("/api/misp-configs/:id/sync", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    
    const config = await storage.getMispConfiguration(id);
    if (!config) return res.status(404).json({ message: "MISP configuration not found" });
    if (!assertTenantAccess(req, res, (config as any).tenantId, "Configuration")) return;
    
    // Sync IOCs from MISP
    const syncResult = await syncFromMisp(config, (req as any).tenantId, (req as any).user?.claims?.sub || (req as any).user?.id);
    auditLog(SecurityEvents.DATA_SYNC, { 
      mispConfigId: id, 
      syncedCount: syncResult.syncedCount,
      skippedCount: syncResult.skippedCount,
      unsupportedCount: syncResult.unsupportedCount,
      unsupportedTypes: syncResult.unsupportedTypes
    }, req);
    res.json(syncResult);
  } catch (error: any) {
    routeLog.error(`Error syncing from MISP: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to sync from MISP" });
  }
});

// Browse MISP events
app.post("/api/misp-configs/:id/browse-events", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    const { limit, page, tags, threatLevel, dateFrom, dateTo, last } = req.body;
    
    const config = await storage.getMispConfiguration(id);
    if (!config) return res.status(404).json({ message: "MISP configuration not found" });
    if (!assertTenantAccess(req, res, (config as any).tenantId, "Configuration")) return;
    
    const mispService = new MispService(config);
    const events = await mispService.searchEvents({
      limit: limit || 50,
      page: page || 1,
      tags,
      threat_level_id: threatLevel,
      from: dateFrom,
      to: dateTo,
      last: last || '30d'
    });
    
    res.json({ events, total: events.length });
  } catch (error: any) {
    routeLog.error(`Error browsing MISP events: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to browse MISP events" });
  }
});

// Get MISP event details with attributes
app.get("/api/misp-configs/:id/events/:eventId", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id, eventId } = req.params;
    
    const config = await storage.getMispConfiguration(id);
    if (!config) return res.status(404).json({ message: "MISP configuration not found" });
    if (!assertTenantAccess(req, res, (config as any).tenantId, "Configuration")) return;
    
    const mispService = new MispService(config);
    const event = await mispService.getEvent(eventId);
    const attributes = await mispService.getEventAttributes(eventId);
    
    res.json({ event, attributes });
  } catch (error: any) {
    routeLog.error(`Error getting MISP event: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to get MISP event" });
  }
});

// Search MISP attributes with filters
app.post("/api/misp-configs/:id/search-attributes", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    const { limit, page, types, tags, threatLevel, dateFrom, dateTo, last, toIds } = req.body;
    
    const config = await storage.getMispConfiguration(id);
    if (!config) return res.status(404).json({ message: "MISP configuration not found" });
    if (!assertTenantAccess(req, res, (config as any).tenantId, "Configuration")) return;
    
    const mispService = new MispService(config);
    const attributes = await mispService.searchAttributes({
      limit: limit || 100,
      page: page || 1,
      type: types,
      tags,
      threat_level_id: threatLevel,
      from: dateFrom,
      to: dateTo,
      last,
      to_ids: toIds
    });
    
    res.json({ attributes, total: attributes.length });
  } catch (error: any) {
    routeLog.error(`Error searching MISP attributes: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to search MISP attributes" });
  }
});

// Import selected attributes as IOCs
app.post("/api/misp-configs/:id/import-attributes", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    const { attributeIds, eventId } = req.body;
    
    const config = await storage.getMispConfiguration(id);
    if (!config) return res.status(404).json({ message: "MISP configuration not found" });
    if (!assertTenantAccess(req, res, (config as any).tenantId, "Configuration")) return;
    
    const tenantId = (req as any).tenantId;
    const userId = (req as any).user?.claims?.sub || (req as any).user?.id;
    const mispService = new MispService(config);
    
    // Validate attributeIds array size to prevent excessive processing
    if (attributeIds && (!Array.isArray(attributeIds) || attributeIds.length > 10000)) {
      return res.status(400).json({ message: "attributeIds must be an array with at most 10000 entries" });
    }

    // Get all attributes for the event or specific ones
    let attributes;
    if (eventId) {
      attributes = await mispService.getEventAttributes(eventId);
      if (attributeIds && attributeIds.length > 0) {
        attributes = attributes.filter((attr: any) => attributeIds.includes(attr.id));
      }
    } else {
      return res.status(400).json({ message: "Event ID is required for importing attributes" });
    }
    
    // Import selected attributes
    let importedCount = 0;
    let skippedCount = 0;
    let unsupportedCount = 0;
    const errors: string[] = [];
    const unsupportedTypes = new Set<string>();

    // Load existing IOCs once — avoids N DB round-trips inside the loop
    const existingIocsForImport = await storage.getIocEntries(tenantId);
    const existingIocSetForImport = new Set(existingIocsForImport.map((e: any) => `${e.type}:${e.value}`));

    // Transform all attributes into valid rows in-memory, then batch insert
    const iocRowsToInsert: any[] = [];
    for (const attribute of attributes) {
      try {
        const iocData = MispService.mispAttributeToIoc(attribute, tenantId, userId);
        if (!iocData) {
          unsupportedCount++;
          unsupportedTypes.add(attribute.type);
          routeLog.warn(`Skipped unsupported MISP attribute type during import: ${attribute.type} (value: ${attribute.value})`);
          continue;
        }
        const iocKey = `${iocData.type}:${iocData.value}`;
        if (existingIocSetForImport.has(iocKey)) { skippedCount++; continue; }
        existingIocSetForImport.add(iocKey);
        iocRowsToInsert.push({ ...iocData, lastSeen: safeDate(iocData.lastSeen), firstSeen: safeDate(iocData.firstSeen) });
      } catch (error: any) {
        errors.push(`Failed to import ${attribute.value}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    // Batch insert in 500-row chunks
    const MISP_CHUNK = 500;
    for (let i = 0; i < iocRowsToInsert.length; i += MISP_CHUNK) {
      try {
        const res2 = await db.insert(iocEntriesTable).values(iocRowsToInsert.slice(i, i + MISP_CHUNK)).onConflictDoNothing().returning({ id: iocEntriesTable.id });
        importedCount += res2.length;
      } catch (error: any) {
        errors.push(`Batch insert error: ${error instanceof Error ? error.message : String(error)}`);
      }
      invalidateIocList(tenantId);
    }
    
    auditLog(SecurityEvents.DATA_SYNC, { 
      mispConfigId: id, 
      eventId, 
      importedCount,
      skippedCount,
      unsupportedCount,
      unsupportedTypes: Array.from(unsupportedTypes)
    }, req);
    
    res.json({ // a batch insert that failed is not a success
      success: errors.length === 0,
      partial: errors.length > 0 && importedCount > 0,
      message: `Imported ${importedCount} IOCs (${skippedCount} duplicates, ${unsupportedCount} unsupported types${errors.length ? `, ${errors.length} batch errors` : ""})`,
      importedCount,
      skippedCount,
      unsupportedCount,
      unsupportedTypes: Array.from(unsupportedTypes),
      errors: errors.length > 0 ? errors : undefined
    });
  } catch (error: any) {
    routeLog.error(`Error importing MISP attributes: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to import attributes" });
  }
});
}
