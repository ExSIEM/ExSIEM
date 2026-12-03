/**
 * Integration webhooks — outbound notification targets. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 *
 * The masking helpers come WITH the routes: a webhook row carries an HMAC
 * secret and an authentication object, and neither may reach the browser.
 */
import type { Express } from "express";
import { maskedFieldError, maskedConfigKey } from "../lib/secretMask";
import { credentialMustBeReentered, bagCredentials } from "../lib/credentialDestination";
import { isAuthenticated } from "../auth";
import { isAllowedWebhookUrl } from "../integrationService";
import { requireAdmin } from "../rbac";
import { apiLimiter, assertTenantAccess, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:webhooks");

export function registerWebhookRoutes(app: Express): void {
// Integration Webhooks Routes
// Webhook rows carry a `secret` (HMAC signing secret) and an `authentication`
// JSONB (e.g. {type:"bearer", token:"..."}). Neither should reach the
// browser — they're operator credentials. Mask uniformly across GET/POST/
// PATCH responses. The DB still holds the real values so the dispatcher
// can sign outbound calls.
const WEBHOOK_MASK = "***hidden***";
// Fields inside `authentication` that describe the auth *shape* (not the
// credential) and are safe — and necessary — for the UI to see so it can
// render and round-trip the config. Everything else in the object is a
// credential and gets masked.
const AUTH_VISIBLE_KEYS = new Set(["type", "scheme", "in", "name", "header", "username", "location", "prefix"]);
const maskWebhook = (w: any) => {
  if (!w) return w;
  // Custom headers routinely carry outbound-auth credentials
  // (Authorization, X-Api-Key, Cookie, bearer tokens) under
  // operator-chosen names, so a key-name denylist can't be trusted to
  // catch them — mask every header value. Benign header values are
  // restored from the stored row on PATCH (see unmaskWebhookInto), so
  // masking them here costs nothing but a hidden display value.
  const maskHeaders = (h: any) =>
    h && typeof h === "object" && !Array.isArray(h)
      ? Object.fromEntries(Object.entries(h).map(([k, v]) =>
          [k, v != null && v !== "" ? WEBHOOK_MASK : v]))
      : h;
  // authentication is credential config: mask every value except the
  // non-secret shape descriptors above (previously only token/password
  // were masked, leaking apiKey/value/secret/etc.).
  const maskAuth = (a: any) =>
    a && typeof a === "object" && !Array.isArray(a)
      ? Object.fromEntries(Object.entries(a).map(([k, v]) =>
          [k, !AUTH_VISIBLE_KEYS.has(k) && v != null && v !== "" ? WEBHOOK_MASK : v]))
      : a;
  return {
    ...w,
    secret: w.secret ? WEBHOOK_MASK : undefined,
    headers: w.headers ? maskHeaders(w.headers) : undefined,
    authentication: w.authentication ? maskAuth(w.authentication) : undefined,
  };
};
// Reverse the mask on write: wherever a client posted back the placeholder
// (an untouched masked field from a prior GET), restore the real stored
// value so a PATCH that doesn't edit a credential doesn't overwrite it with
// the mask string — and doesn't drop a benign header we masked for display.
const unmaskWebhookInto = (incoming: any, stored: any) => {
  if (incoming && typeof incoming === "object" && stored && typeof stored === "object") {
    for (const k of Object.keys(incoming)) {
      if (incoming[k] === WEBHOOK_MASK) incoming[k] = stored[k];
    }
  }
  return incoming;
};

app.get("/api/webhooks", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const webhooks = await storage.getIntegrationWebhooks(tenantId);
    res.json(webhooks.map(maskWebhook));
  } catch (error: any) {
    routeLog.error(`Error fetching webhooks: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch webhooks" });
  }
});

app.post("/api/webhooks", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = req.user?.claims?.sub || req.user?.id;
    // Whitelist allowed fields — prevents tenantId/createdBy injection from req.body
    const { name, description, url, method, headers, authentication, events, payloadTemplate, retryPolicy, isEnabled, secret } = req.body;
    if (!name || !url) {
      return res.status(400).json({ message: "name and url are required" });
    }
    // events maps to a Postgres text[] column; a non-array value (e.g. a bare
    // string) fails the insert and surfaced as an opaque 500. Reject early.
    if (events !== undefined && events !== null && !Array.isArray(events)) {
      return res.status(400).json({ message: "events must be an array of event names" });
    }
    // unmaskWebhookInto restores a round-tripped placeholder from the STORED
    // webhook on a PATCH. A create has no stored webhook, so the placeholder
    // would become the signing secret (and the auth header value) verbatim —
    // every delivery would then be signed with "***hidden***" and rejected by
    // the receiver, with nothing in the UI to distinguish it from a real secret.
    {
      const maskedCreate = maskedFieldError({ secret }, ["secret"])
        ?? (maskedConfigKey(headers, () => true)
            ? `headers.${maskedConfigKey(headers, () => true)} is the redaction placeholder shown in API responses, not a credential — supply the real value`
            : null)
        ?? (maskedConfigKey(authentication, () => true)
            ? `authentication.${maskedConfigKey(authentication, () => true)} is the redaction placeholder shown in API responses, not a credential — supply the real value`
            : null);
      if (maskedCreate) return res.status(400).json({ message: maskedCreate });
    }
    // SSRF guard — reject loopback / private ranges / link-local / file://
    // / non-http(s) schemes. Without this, an admin could point a webhook
    // at 169.254.169.254 (cloud metadata) or http://localhost:5432 and
    // turn an outbound-only feature into an internal-network scanner.
    // For on-prem deployments that legitimately webhook an internal SIEM,
    // set WEBHOOK_ALLOW_PRIVATE=true to skip this check.
    if (process.env.WEBHOOK_ALLOW_PRIVATE !== 'true' && !isAllowedWebhookUrl(String(url))) {
      return res.status(400).json({
        message: "Webhook URL must be http(s) and point at a public host. " +
                 "Set WEBHOOK_ALLOW_PRIVATE=true on the server to allow private / loopback addresses.",
      });
    }
    const webhook = await storage.createIntegrationWebhook({
      name, description, url, method, headers, authentication, events, payloadTemplate, retryPolicy, isEnabled, secret,
      tenantId, createdBy: userId,
    });
    res.json(maskWebhook(webhook));
  } catch (error: any) {
    routeLog.error(`Error creating webhook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to create webhook" });
  }
});

app.get("/api/webhooks/:id/logs", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const webhook = await storage.getIntegrationWebhook(req.params.id);
    if (!webhook) return res.status(404).json({ message: "Webhook not found" });
    if (!assertTenantAccess(req, res, (webhook as any).tenantId, "Webhook")) return;
    const logs = await storage.getWebhookLogs(req.params.id);
    res.json(logs);
  } catch (error: any) {
    routeLog.error(`Error fetching webhook logs: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch webhook logs" });
  }
});

// Single-item GET (API_GAPS backlog closure). Secrets masked with maskWebhook,
// exactly as the list route — the response never carries the plaintext secret.
app.get("/api/webhooks/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const webhook = await storage.getIntegrationWebhook(req.params.id);
    if (!webhook) return res.status(404).json({ message: "Webhook not found" });
    if (!assertTenantAccess(req, res, (webhook as any).tenantId, "Webhook")) return;
    res.json(maskWebhook(webhook));
  } catch (error: any) {
    routeLog.error(`Error fetching webhook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch webhook" });
  }
});

app.patch("/api/webhooks/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const webhook = await storage.getIntegrationWebhook(req.params.id);

    if (!webhook) return res.status(404).json({ message: "Webhook not found" });
    if (!assertTenantAccess(req, res, (webhook as any).tenantId, "Webhook")) return;
    
    const { tenantId: _, createdBy: __, ...updateData } = req.body;
    // Same text[] guard as create: a non-array events value would crash the
    // update with a 500 instead of a clean validation error.
    if (updateData.events !== undefined && updateData.events !== null && !Array.isArray(updateData.events)) {
      return res.status(400).json({ message: "events must be an array of event names" });
    }
    // A new url with masked/omitted header or authentication credentials would
    // send the stored ones to it: they must be entered again in plaintext
    // (server/lib/credentialDestination.ts). Judged on the raw body, before
    // any stored value is restored into it. Every header value is masked on
    // read (names are operator-chosen), so every stored header counts.
    {
      const w = webhook as any;
      const moved = updateData.url !== undefined && String(updateData.url) !== String(w.url ?? "") ? "url" : null;
      const creds = [
        ...bagCredentials("headers", w.headers, updateData.headers, () => true),
        ...bagCredentials("authentication", w.authentication, updateData.authentication, (k) => !AUTH_VISIBLE_KEYS.has(k)),
      ];
      const problem = credentialMustBeReentered(moved, creds);
      if (problem) return res.status(400).json({ message: problem });
    }
    // Reject placeholder-mask round-trip: if the client posts a masked
    // value back, restore the real stored value so we don't overwrite the
    // real secret/token (or drop a benign header we masked for display).
    if (updateData.secret === WEBHOOK_MASK) delete updateData.secret;
    if (updateData.headers) unmaskWebhookInto(updateData.headers, (webhook as any).headers);
    if (updateData.authentication) unmaskWebhookInto(updateData.authentication, (webhook as any).authentication);
    // Re-validate URL on PATCH so the SSRF guard can't be bypassed by
    // creating with a public URL and then editing it to a private one.
    if (updateData.url !== undefined
        && process.env.WEBHOOK_ALLOW_PRIVATE !== 'true'
        && !isAllowedWebhookUrl(String(updateData.url))) {
      return res.status(400).json({
        message: "Webhook URL must be http(s) and point at a public host. " +
                 "Set WEBHOOK_ALLOW_PRIVATE=true on the server to allow private / loopback addresses.",
      });
    }
    const updated = await storage.updateIntegrationWebhook(req.params.id, updateData);
    res.json(maskWebhook(updated));
  } catch (error: any) {
    routeLog.error(`Error updating webhook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update webhook" });
  }
});

app.delete("/api/webhooks/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const webhook = await storage.getIntegrationWebhook(req.params.id);
    
    if (!webhook) return res.status(404).json({ message: "Webhook not found" });
    if (!assertTenantAccess(req, res, (webhook as any).tenantId, "Webhook")) return;
    
    await storage.deleteIntegrationWebhook(req.params.id, (req as any).tenantId);
    res.json({ success: true });
  } catch (error: any) {
    routeLog.error(`Error deleting webhook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete webhook" });
  }
});
}
