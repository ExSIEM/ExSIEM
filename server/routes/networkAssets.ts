/**
 * Network assets — the inventory an offense is correlated against. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 *
 * handleGetNetworkAssets comes with them: /api/network-assets and
 * /api/network/assets are two paths onto one handler.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { db } from "../db";
import { requireAdmin } from "../rbac";
import { upload } from "../routes/shared";
import { apiLimiter, assertTenantAccess, enforceTenantIsolation, uploadLimiter } from "../security";
import { storage } from "../storage";
import { parseCsvTable } from "@shared/csvRecords";
import { insertNetworkAssetSchema, patchNetworkAssetSchema } from "@shared/schema";
import { sql } from "drizzle-orm";
import type { NetworkAssetFilter } from "../networkAssetFilter";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:network-assets");

export function registerNetworkAssetRoutes(app: Express): void {

// Network Assets API
async function handleGetNetworkAssets(req: any, res: any) {
  try {
    const tenantId = (req as any).tenantId;
    // ?search (name/hostname/IP/MAC/owner), ?segmentId, ?limit (1..1000, default
    // 1000) and ?offset, with X-Total-Count for the filtered population. The
    // page used to receive the newest 1,000 as a bare array and render them all.
    const q = req.query ?? {};
    const filter: NetworkAssetFilter = {
      search: typeof q.search === "string" ? q.search.trim() : "",
      segmentId: typeof q.segmentId === "string" && q.segmentId !== "all" ? q.segmentId : undefined,
      limit: Math.min(Math.max(parseInt(q.limit as string, 10) || 1000, 1), 1000),
      offset: Math.max(parseInt(q.offset as string, 10) || 0, 0),
    };
    const [assets, total] = await Promise.all([
      storage.getNetworkAssets(tenantId ?? undefined, filter),
      storage.countNetworkAssets(tenantId ?? undefined, filter),
    ]);
    res.setHeader("X-Total-Count", String(total));

    // Join the latest risk score per asset so the UI can render the
    // riskScore / riskCategory badge without a second request. The
    // assetRiskEngine writes to asset_risk_scores on a 15-min cycle;
    // before its first run the join below returns nothing and the UI
    // simply omits the badge.
    const assetIds = assets.map((a: any) => a.id);
    const scoreMap = new Map<string, { riskScore: number; riskCategory: string }>();
    if (assetIds.length > 0 && tenantId) {
      try {
        const idsLit = '{' + assetIds.map((id: string) => `"${String(id).replace(/"/g, '\\"')}"`).join(',') + '}';
        const r = await db.execute(sql`
          SELECT asset_id, risk_score, risk_category
          FROM asset_risk_scores
          WHERE tenant_id = ${tenantId}
            AND asset_id = ANY(${idsLit}::text[])
        `);
        const rows = ((r as any).rows ?? r) as Array<{ asset_id: string; risk_score: number; risk_category: string }>;
        for (const row of rows) {
          scoreMap.set(row.asset_id, { riskScore: row.risk_score, riskCategory: row.risk_category });
        }
      } catch {
        // table may not exist yet on a brand-new install — engine creates
        // it on first cycle. Just omit risk scores rather than 500.
      }
    }

    const enriched = assets.map((a: any) => {
      const score = scoreMap.get(a.id);
      return score ? { ...a, riskScore: score.riskScore, riskCategory: score.riskCategory } : a;
    });
    res.json(enriched);
  } catch (error: any) {
    routeLog.error(`Error fetching network assets: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch network assets" });
  }
}

app.get('/api/network-assets', apiLimiter, isAuthenticated, enforceTenantIsolation, handleGetNetworkAssets);
// Alias
app.get('/api/network/assets', apiLimiter, isAuthenticated, enforceTenantIsolation, handleGetNetworkAssets);

app.post(['/api/network-assets', '/api/network/assets'], apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const userId = req.user?.claims?.sub || req.user?.id;
    const user = await storage.getUser(userId);
    const _assetDataParsed = insertNetworkAssetSchema.safeParse({
      ...req.body,
      tenantId: (req as any).tenantId ?? user?.tenantId,
      lastSeen: new Date(),
      discoveredAt: new Date(),
    });
    if (!_assetDataParsed.success) return res.status(400).json({ message: "Validation failed", details: _assetDataParsed.error.errors });
    const assetData = _assetDataParsed.data;
    const asset = await storage.createNetworkAsset(assetData);
    res.json(asset);
  } catch (error: any) {
    routeLog.error(`Error creating network asset: ${error?.message ?? String(error)}`, { stack: error?.stack });
    if (error?.name === "ZodError" && error?.errors) {
      const fieldErrors = error.errors.map((e: any) => `${e.path.join(".")}: ${e.message}`).join("; ");
      return res.status(400).json({ message: `Validation failed: ${fieldErrors}` });
    }
    res.status(400).json({ message: "Failed to create network asset" });
  }
});

// Single-item GET (API_GAPS backlog closure). Same tenant gate as the PATCH.
app.get('/api/network-assets/:id', apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const asset = await storage.getNetworkAsset(req.params.id);
    if (!asset) return res.status(404).json({ message: "Network asset not found" });
    if (!assertTenantAccess(req, res, (asset as any).tenantId, "Resource")) return;
    res.json(asset);
  } catch (error: any) {
    routeLog.error(`Error fetching network asset: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch network asset" });
  }
});

app.patch('/api/network-assets/:id', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;
    const existing = await storage.getNetworkAsset(id);
    if (!existing) return res.status(404).json({ message: "Network asset not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "Resource")) return;
    // Strict: an unknown key is a 400, not a silently dropped field, and the
    // whole body is validated before storage is touched so a rejected PATCH
    // cannot half-write over a previously valid asset.
    const _updateParsed = patchNetworkAssetSchema.safeParse(req.body);
    if (!_updateParsed.success) return res.status(400).json({ message: "Validation failed", details: _updateParsed.error.errors });
    const updateData = _updateParsed.data;
    const asset = await storage.updateNetworkAsset(id, updateData);
    res.json(asset);
  } catch (error: any) {
    routeLog.error(`Error updating network asset: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update network asset" });
  }
});

app.delete('/api/network-assets/:id', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;
    const existing = await storage.getNetworkAsset(id);
    if (!existing) return res.status(404).json({ message: "Network asset not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "Resource")) return;
    await storage.deleteNetworkAsset(id, (req as any).tenantId);
    res.json({ message: "Network asset deleted successfully" });
  } catch (error: any) {
    routeLog.error(`Error deleting network asset: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete network asset" });
  }
});

// Network Assets CSV Import
app.post('/api/network-assets/import-csv', uploadLimiter, isAuthenticated, requireAdmin, apiLimiter, enforceTenantIsolation, upload.single('file'), async (req: any, res) => {
  try {
    const userId = req.user?.claims?.sub || req.user?.id;
    const user = await storage.getUser(userId);
    
    if (!req.file) {
      return res.status(400).json({ message: "No file uploaded" });
    }

    const csvContent = req.file.buffer.toString('utf-8');
    // Whole records, not lines: a quoted newline in `location` used to import a
    // truncated asset AND report the remainder as a separate bad row — one
    // valid file, "1 success, 1 error" (v80 CODE-REVIEW-001).
    const assetTable = parseCsvTable(csvContent);
    if (assetTable.error) {
      return res.status(400).json({ message: assetTable.error });
    }
    const lines = assetTable.rows;

    // Quote-aware CSV line split (matches the network-segments importer). A
    // naive split(',') corrupted any quoted field containing a comma
    // (e.g. operating_system="Windows Server 2019, Datacenter") — the row was
    // sharded into extra columns, shifting every subsequent value so the wrong
    // string landed in ip_address/hostname, persisting bad inventory rows or
    // tripping the required-field check.
    // The inline splitter that used to live here is gone: parseCsvRecords does
    // the quote handling for every importer, and this copy could not see a
    // record boundary at all. It also stripped stray leading/trailing quotes
    // from each value, which a correct parser has already consumed.
    const headers = assetTable.headers.map((h: string) => h.toLowerCase());
    const results = { success: 0, failed: 0, errors: [] as string[] };

    // Get existing segments for segment_name lookup
    const existingSegments = await storage.getNetworkSegments(user?.tenantId ?? undefined);
    const segmentMap = new Map(existingSegments.map((s: any) => [s.name.toLowerCase(), s.id]));

    for (let i = 0; i < lines.length; i++) {
      const values = lines[i];
      const row: Record<string, string> = {};
      headers.forEach((header: string, index: number) => {
        row[header] = values[index] || '';
      });

      try {
        // Required fields
        const name = row['name'];
        const assetType = row['asset_type'] || row['assettype'] || row['type'];
        const ipAddress = row['ip_address'] || row['ipaddress'] || row['ip'];

        if (!name || !assetType || !ipAddress) {
          results.errors.push(`${assetTable.labelOf(i)}: Missing required field (name, asset_type, or ip_address)`);
          results.failed++;
          continue;
        }

        // Optional fields
        const macAddress = row['mac_address'] || row['macaddress'] || row['mac'];
        const hostname = row['hostname'] || row['host'];
        const operatingSystem = row['operating_system'] || row['operatingsystem'] || row['os'];
        // Canonical asset status vocab is active/inactive/maintenance (template,
        // form, discovery, agent-inventory all use these). The old "online"
        // default was an off-value: no STATUS_COLORS entry (gray badge) and it
        // matched neither the active nor inactive grouping.
        const rawStatus = (row['status'] || '').toLowerCase();
        const status = ['active', 'inactive', 'maintenance', 'decommissioned'].includes(rawStatus) ? rawStatus : 'active';
        const segmentName = row['segment_name'] || row['segmentname'] || row['segment'];

        // Lookup segment ID by name
        let segmentId = undefined;
        if (segmentName) {
          segmentId = segmentMap.get(segmentName.toLowerCase());
        }

        // Validate the row with the shared asset schema — the same object the
        // REST create/update paths use. Before this, the importer built the row
        // by hand and handed it straight to storage, so a CSV was a way in for
        // exactly the malformed names/IPs/types the API now rejects. The throw
        // is caught by the per-row handler below and reported as a row error.
        const parsedRow = insertNetworkAssetSchema.safeParse({
          name,
          assetType,
          ipAddress,
          macAddress: macAddress || undefined,
          hostname: hostname || undefined,
          operatingSystem: operatingSystem || undefined,
          status: status,
          segmentId: segmentId,
          tenantId: (req as any).tenantId ?? user?.tenantId,
          lastSeen: new Date(),
          discoveredAt: new Date()
        });
        if (!parsedRow.success) {
          const detail = parsedRow.error.errors.map((e: any) => `${e.path.join(".") || "row"}: ${e.message}`).join("; ");
          results.errors.push(`${assetTable.labelOf(i)}: ${detail}`);
          results.failed++;
          continue;
        }
        await storage.createNetworkAsset(parsedRow.data);

        results.success++;
      } catch (error: any) {
        results.errors.push(`${assetTable.labelOf(i)}: ${error.message || 'Unknown error'}`);
        results.failed++;
      }
    }

    res.json({
      message: `CSV import completed: ${results.success} assets created, ${results.failed} failed`,
      ...results
    });
  } catch (error: any) {
    routeLog.error(`Error importing assets CSV: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to import CSV" });
  }
});
}
