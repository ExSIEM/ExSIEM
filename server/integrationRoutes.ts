import { isAuthenticated } from "./auth";
import { partialForPatch } from "@shared/schema";
import { requireAdmin } from "./rbac";
import { Router, Request, Response } from 'express';
import { createChildLogger } from "./logger";
const intRouteLog = createChildLogger("intRoute");
import { db } from './db';
import { integrationConnectors, insertIntegrationConnectorSchema } from '@shared/schema';
import { eq, and, desc } from 'drizzle-orm';
import { z } from 'zod';
import { testIntegrationConnection, sendNotificationToAllIntegrations, isAllowedWebhookUrl, webhookSchemeProblem, INTEGRATION_SECRET_KEYS, isSensitiveHeaderName } from './integrationService';
import { encryptField, isEncrypted, encryptWebhookEndpoint } from './security';
import { integrationWriteProblem } from './lib/credentialDestination';

// Encrypt credential sub-keys in a connector `config` at rest. Idempotent: a value
// already in ciphertext form (isEncrypted) is left as-is, so re-saving a masked/
// unchanged config never double-encrypts. Mirrors decryptConfigSecrets on the read
// side (integrationService). config.webhookUrl IS now in INTEGRATION_SECRET_KEYS (a chat
// webhook URL embeds a bearer token), and the top-level apiEndpoint COLUMN is encrypted
// separately via encryptWebhookEndpoint for webhook providers — both were previously
// stored plaintext while masked on read. SSRF/mask-restore run on plaintext first, then
// encryption is the last step before persistence.
export function encryptConfigSecrets(
  config: Record<string, any> | null | undefined,
  existingConfig?: Record<string, any> | null | undefined,
): Record<string, any> | null | undefined {
  if (!config || typeof config !== 'object') return config;
  const out: Record<string, any> = { ...config };
  for (const k of INTEGRATION_SECRET_KEYS) {
    const v = out[k];
    // The mask sentinel echoed by GET responses means "this secret is unchanged".
    // Never persist the placeholder: restore the previously-stored (encrypted)
    // value when we have it, otherwise drop the key so the secret is left
    // untouched. Writing the sentinel through would destroy the real secret —
    // `.set({ config })` replaces the whole jsonb column, so for token/key-only
    // providers (no SSRF-checked webhookUrl to trip a 400) every subsequent
    // dispatch would auth with "••••••••" and silently fail.
    if (typeof v === 'string' && v === '••••••••') {
      const prev = existingConfig && typeof existingConfig === 'object' ? existingConfig[k] : undefined;
      if (prev !== undefined) out[k] = prev; else delete out[k];
      continue;
    }
    if (typeof v === 'string' && v.length > 0 && !isEncrypted(v)) out[k] = encryptField(v);
  }
  // Nested custom_webhook headers: encrypt sensitive-named header values at rest,
  // honoring the same mask-sentinel round-trip as the top-level keys (a re-submitted
  // '••••••••' means "unchanged" → restore the prior encrypted value, never persist
  // the placeholder). Non-sensitive headers (Content-Type, etc.) pass through.
  if (out.headers && typeof out.headers === 'object' && !Array.isArray(out.headers)) {
    const prevHeaders = (existingConfig && typeof existingConfig === 'object' && existingConfig.headers && typeof existingConfig.headers === 'object')
      ? existingConfig.headers as Record<string, any> : undefined;
    const h: Record<string, any> = { ...out.headers };
    for (const name of Object.keys(h)) {
      const val = h[name];
      if (typeof val !== 'string' || !isSensitiveHeaderName(name)) continue;
      if (val === '••••••••') {
        const prev = prevHeaders ? prevHeaders[name] : undefined;
        if (prev !== undefined) h[name] = prev; else delete h[name];
        continue;
      }
      if (val.length > 0 && !isEncrypted(val)) h[name] = encryptField(val);
    }
    out.headers = h;
  }
  return out;
}

const router = Router();

const getTenantId = (req: Request): string => {
  return (req as any).tenantId || '';
};

/**
 * The name of a field in a client's request that holds something shaped like
 * this server's own ciphertext, or null.
 *
 * A client never has a reason to send ciphertext: GET masks every secret, and
 * the mask is what means "unchanged". But the write paths below treat an
 * already-encrypted value as "ours, already validated" — they store it as-is
 * and skip the webhook-URL (SSRF) check on it. So a ciphertext-shaped string
 * FROM THE CLIENT walked past that check and into the row, to be decrypted and
 * dialled at dispatch time (deferred as D-10 in the September 2026 review).
 * Only a value this server restored from the stored row may be ciphertext.
 */
export function clientSuppliedCiphertext(body: any): string | null {
  if (!body || typeof body !== 'object') return null;
  if (typeof body.apiEndpoint === 'string' && isEncrypted(body.apiEndpoint)) return 'apiEndpoint';
  const cfg = body.config;
  if (cfg && typeof cfg === 'object' && !Array.isArray(cfg)) {
    for (const [k, v] of Object.entries(cfg)) {
      if (typeof v === 'string' && isEncrypted(v)) return `config.${k}`;
    }
    const headers = (cfg as any).headers;
    if (headers && typeof headers === 'object' && !Array.isArray(headers)) {
      for (const [k, v] of Object.entries(headers)) {
        if (typeof v === 'string' && isEncrypted(v)) return `config.headers.${k}`;
      }
    }
  }
  return null;
}
const CIPHERTEXT_REFUSED = (field: string) =>
  ({ error: `${field} looks like stored ciphertext. Send the new value, or the mask (••••••••) to keep the stored one.`, field });

router.get('/', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    
    const connectors = await db.select()
      .from(integrationConnectors)
      .where(eq(integrationConnectors.tenantId, tenantId))
      .orderBy(desc(integrationConnectors.createdAt));

    const sanitizedConnectors = connectors.map((c: any) => sanitizeConnector(c));

    return res.json(sanitizedConnectors);
  } catch (error: any) {
    intRouteLog.error(`Error fetching integrations: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    intRouteLog.error(`GET / failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to fetch integrations' });
  }
});

router.get('/:id', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;

    const [connector] = await db.select()
      .from(integrationConnectors)
      .where(and(
        eq(integrationConnectors.id, id),
        eq(integrationConnectors.tenantId, tenantId)
      ))
      .limit(1);

    if (!connector) {
      return res.status(404).json({ error: 'Integration not found' });
    }

    return res.json(sanitizeConnector(connector));
  } catch (error: any) {
    intRouteLog.error(`Error fetching integration: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    intRouteLog.error(`GET /:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to fetch integration' });
  }
});

const createIntegrationSchema = z.object({
  name: z.string().min(1).max(100),
  description: z.string().optional(),
  connectorType: z.enum(['ticketing', 'notification', 'threat_intel', 'siem_export', 'soar', 'email', 'sms', 'chat']),
  provider: z.enum(['slack', 'discord', 'teams', 'telegram', 'mattermost', 'email_smtp', 'custom_webhook', 'jira', 'servicenow', 'pagerduty', 'opsgenie', 'ntfy', 'twilio']),
  isEnabled: z.boolean().default(true),
  apiEndpoint: z.string().url().optional(),
  config: z.record(z.string(), z.any()),
});

router.post('/', isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);

    // Accept `type` as a common alias for `provider`. UI's provider dropdown
    // emits `type:"slack"` but the schema column is `provider`. Infer a
    // sensible `connectorType` from the provider so the caller only chooses
    // one — slack/discord/teams etc. become 'chat', email_smtp → 'email',
    // jira/servicenow → 'ticketing'. Saves operators from having to know
    // the implementation taxonomy.
    const PROVIDER_CONNECTOR_KIND: Record<string, string> = {
      slack: "chat", discord: "chat", teams: "chat", telegram: "chat", mattermost: "chat",
      email_smtp: "email",
      jira: "ticketing", servicenow: "ticketing",
      pagerduty: "notification", opsgenie: "notification", ntfy: "notification", custom_webhook: "notification",
      twilio: "sms",
    };
    const inferredProvider = req.body.provider ?? req.body.type;
    const normalisedBody = {
      ...req.body,
      provider:      inferredProvider,
      connectorType: req.body.connectorType ?? (inferredProvider ? PROVIDER_CONNECTOR_KIND[String(inferredProvider).toLowerCase()] : undefined),
    };

    const planted = clientSuppliedCiphertext(normalisedBody);
    if (planted) return res.status(400).json(CIPHERTEXT_REFUSED(planted));
    const validation = createIntegrationSchema.safeParse(normalisedBody);
    if (!validation.success) {
      return res.status(400).json({ error: 'Invalid request', details: validation.error.issues });
    }

    const data = validation.data;
    // instanceUrl / baseUrl / hecUrl / serverUrl are fetch targets too (server/lib/credentialDestination.ts).
    const destProblem = integrationWriteProblem(data as any);
    if (destProblem) return res.status(400).json({ error: destProblem });

    // Validate any webhook URL stored at write time (not just at send time). Both
    // config.webhookUrl and the top-level apiEndpoint column are used as fetch
    // targets by the send path, so both must be public-URL checked here for early
    // feedback / defense-in-depth (the send path re-validates with DNS too).
    const configWebhookUrl = (data.config as any)?.webhookUrl;
    if (configWebhookUrl && !isAllowedWebhookUrl(String(configWebhookUrl))) {
      return res.status(400).json({ error: 'Webhook URL in config is not allowed (private/loopback addresses blocked)' });
    }
    if (configWebhookUrl && webhookSchemeProblem(String(configWebhookUrl))) {
      return res.status(400).json({ error: `Webhook URL in config: ${webhookSchemeProblem(String(configWebhookUrl))}` });
    }
    if (data.apiEndpoint && !isAllowedWebhookUrl(String(data.apiEndpoint))) {
      return res.status(400).json({ error: 'apiEndpoint URL is not allowed (private/loopback addresses blocked)' });
    }
    if (data.apiEndpoint && webhookSchemeProblem(String(data.apiEndpoint))) {
      return res.status(400).json({ error: `apiEndpoint: ${webhookSchemeProblem(String(data.apiEndpoint))}` });
    }

    const [connector] = await db.insert(integrationConnectors)
      .values({
        tenantId,
        name: data.name,
        description: data.description,
        connectorType: data.connectorType,
        provider: data.provider,
        isEnabled: data.isEnabled,
        // Encrypt the apiEndpoint bearer secret for webhook providers (SSRF-checked on
        // plaintext above); non-webhook endpoints pass through unchanged.
        apiEndpoint: encryptWebhookEndpoint(data.provider, data.apiEndpoint),
        config: encryptConfigSecrets(data.config) as any,
        status: 'configuring',
      })
      .returning();

    // Strip secrets from the echoed row, same as the GET endpoints — a
    // create/update response must not return apiKey/botToken/authHeader or the
    // apiEndpoint webhook secret in clear.
    return res.status(201).json(sanitizeConnector(connector));
  } catch (error: any) {
    intRouteLog.error(`Error creating integration: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    intRouteLog.error(`POST / failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to create integration' });
  }
});

router.patch('/:id', isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;

    // Checked on the raw body, before any stored value is restored into it.
    const planted = clientSuppliedCiphertext(req.body);
    if (planted) return res.status(400).json(CIPHERTEXT_REFUSED(planted));

    const updateSchema = partialForPatch(createIntegrationSchema);
    const validation = updateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: 'Invalid request', details: validation.error.issues });
    }

    const [existing] = await db.select()
      .from(integrationConnectors)
      .where(and(
        eq(integrationConnectors.id, id),
        eq(integrationConnectors.tenantId, tenantId)
      ))
      .limit(1);

    if (!existing) {
      return res.status(404).json({ error: 'Integration not found' });
    }

    const existingCfg = ((existing as any)?.config ?? {}) as Record<string, any>;

    // Moving a destination (instanceUrl, hecUrl, apiEndpoint, …) while keeping a
    // masked/omitted credential would send that credential to the new host —
    // refused, naming the field (server/lib/credentialDestination.ts).
    const destProblem = integrationWriteProblem(validation.data as any, existing as any);
    if (destProblem) return res.status(400).json({ error: destProblem });

    // A resubmitted masked webhookUrl / apiEndpoint ("••••••••") echoed from a GET
    // means "unchanged" — restore the stored value BEFORE the SSRF check, else the
    // round-trip 400s (the sentinel is not a public URL) or persists the placeholder.
    // Unlike the secret sub-keys, webhookUrl/apiEndpoint are URLs (not in
    // INTEGRATION_SECRET_KEYS), so encryptConfigSecrets does not restore them.
    if (validation.data.config && (validation.data.config as any).webhookUrl === '••••••••') {
      if (existingCfg.webhookUrl !== undefined) (validation.data.config as any).webhookUrl = existingCfg.webhookUrl;
      else delete (validation.data.config as any).webhookUrl;
    }
    if (validation.data.apiEndpoint === '••••••••') {
      validation.data.apiEndpoint = (existing as any)?.apiEndpoint;
    }

    // Validate any webhook URL / apiEndpoint stored at write time. A resubmitted-masked
    // value was already restored above to the stored (now ENCRYPTED) value — skip the
    // SSRF re-check on ciphertext (it was validated as plaintext at its original write;
    // isAllowedWebhookUrl on a ciphertext blob would 400 every unchanged edit).
    const patchWebhookUrl = (validation.data.config as any)?.webhookUrl;
    if (patchWebhookUrl && !isEncrypted(String(patchWebhookUrl)) && !isAllowedWebhookUrl(String(patchWebhookUrl))) {
      return res.status(400).json({ error: 'Webhook URL in config is not allowed (private/loopback addresses blocked)' });
    }
    if (patchWebhookUrl && !isEncrypted(String(patchWebhookUrl)) && webhookSchemeProblem(String(patchWebhookUrl))) {
      return res.status(400).json({ error: `Webhook URL in config: ${webhookSchemeProblem(String(patchWebhookUrl))}` });
    }
    if (validation.data.apiEndpoint && !isEncrypted(String(validation.data.apiEndpoint)) && !isAllowedWebhookUrl(String(validation.data.apiEndpoint))) {
      return res.status(400).json({ error: 'apiEndpoint URL is not allowed (private/loopback addresses blocked)' });
    }
    if (validation.data.apiEndpoint && !isEncrypted(String(validation.data.apiEndpoint)) && webhookSchemeProblem(String(validation.data.apiEndpoint))) {
      return res.status(400).json({ error: `apiEndpoint: ${webhookSchemeProblem(String(validation.data.apiEndpoint))}` });
    }
    // Encrypt a CHANGED apiEndpoint (plaintext) for webhook providers before persisting;
    // an unchanged (mask-restored, already-encrypted) value passes through (idempotent).
    if (validation.data.apiEndpoint !== undefined) {
      const prov = (validation.data as any).provider ?? (existing as any).provider;
      validation.data.apiEndpoint = encryptWebhookEndpoint(prov, validation.data.apiEndpoint);
    }

    // MERGE the config jsonb over the stored one — never full-replace it. A blind
    // .set({ config }) overwrites the whole column, silently wiping any key the
    // caller didn't resend on a partial PATCH (webhookUrl/channel/…) — the connector
    // then fails all delivery while still showing status:'active'. Encrypt the
    // incoming secret sub-keys (restoring resubmitted masked sentinels from the
    // stored config), then layer them over the existing config. Mirrors the
    // productionSiem /api/siem/integrations PATCH, which was fixed for exactly this.
    if (validation.data.config) {
      validation.data.config = { ...existingCfg, ...(encryptConfigSecrets(validation.data.config, existingCfg) as any) } as any;
    }
    const [updated] = await db.update(integrationConnectors)
      .set({
        ...validation.data,
        updatedAt: new Date(),
      })
      .where(and(
        eq(integrationConnectors.id, id),
        eq(integrationConnectors.tenantId, tenantId)
      ))
      .returning();

    return res.json(sanitizeConnector(updated));
  } catch (error: any) {
    intRouteLog.error(`PATCH /:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to update integration' });
  }
});

router.delete('/:id', isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;

    const [deleted] = await db.delete(integrationConnectors)
      .where(and(
        eq(integrationConnectors.id, id),
        eq(integrationConnectors.tenantId, tenantId)
      ))
      .returning({ id: integrationConnectors.id });

    if (!deleted) {
      return res.status(404).json({ error: 'Integration not found' });
    }

    return res.json({ success: true, id: deleted.id });
  } catch (error: any) {
    intRouteLog.error(`Error deleting integration: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    intRouteLog.error(`DELETE /:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to delete integration' });
  }
});

router.post('/:id/test', isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;

    const [connector] = await db.select()
      .from(integrationConnectors)
      .where(and(
        eq(integrationConnectors.id, id),
        eq(integrationConnectors.tenantId, tenantId)
      ))
      .limit(1);

    if (!connector) {
      return res.status(404).json({ error: 'Integration not found' });
    }

    const result = await testIntegrationConnection({
      provider: connector.provider,
      apiEndpoint: connector.apiEndpoint,
      config: connector.config as Record<string, any>,
    });

    if (result.success) {
      await db.update(integrationConnectors)
        .set({ status: 'active', lastSyncAt: new Date(), lastError: null })
        .where(and(eq(integrationConnectors.id, id), eq(integrationConnectors.tenantId, tenantId)));
    } else {
      await db.update(integrationConnectors)
        .set({ status: 'error', lastError: result.error })
        .where(and(eq(integrationConnectors.id, id), eq(integrationConnectors.tenantId, tenantId)));
    }

    return res.json(result);
  } catch (error: any) {
    intRouteLog.error(`Error testing integration: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    intRouteLog.error(`POST /:id/test failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to test integration' });
  }
});

router.post('/:id/toggle', isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;

    const [connector] = await db.select()
      .from(integrationConnectors)
      .where(and(
        eq(integrationConnectors.id, id),
        eq(integrationConnectors.tenantId, tenantId)
      ))
      .limit(1);

    if (!connector) {
      return res.status(404).json({ error: 'Integration not found' });
    }

    const [updated] = await db.update(integrationConnectors)
      .set({ isEnabled: !connector.isEnabled, updatedAt: new Date() })
      .where(and(eq(integrationConnectors.id, id), eq(integrationConnectors.tenantId, tenantId)))
      .returning();

    return res.json(sanitizeConnector(updated));
  } catch (error: any) {
    intRouteLog.error(`Error toggling integration: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    intRouteLog.error(`POST /:id/toggle failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to toggle integration' });
  }
});

router.post('/broadcast', isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    
    const broadcastSchema = z.object({
      title: z.string().min(1),
      message: z.string().min(1),
      severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
      source: z.string().default('Manual Broadcast'),
      providers: z.array(z.string()).optional(),
    });

    const validation = broadcastSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: 'Invalid request', details: validation.error.issues });
    }

    const data = validation.data;
    
    const results = await sendNotificationToAllIntegrations(
      tenantId,
      {
        title: data.title,
        message: data.message,
        severity: data.severity,
        source: data.source,
        timestamp: new Date().toISOString(),
      },
      data.providers
    );

    // Single pass over results — was 1 some() + 2 filter().length scans
    // over the same array. Tally sent/failed in one walk and derive
    // success from sent > 0.
    let sent = 0, failed = 0;
    for (const r of results) (r.success ? sent++ : failed++);
    return res.json({
      success: sent > 0,
      results,
      sent,
      failed,
    });
  } catch (error: any) {
    intRouteLog.error(`Error broadcasting notification: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    intRouteLog.error(`POST /broadcast failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to broadcast notification' });
  }
});

router.get('/providers/available', isAuthenticated, async (req: Request, res: Response) => {
  const providers = [
    {
      id: 'slack',
      name: 'Slack',
      description: 'Send alerts to Slack channels via incoming webhooks',
      type: 'chat',
      icon: 'slack',
      configFields: [
        { key: 'webhookUrl', label: 'Webhook URL', type: 'url', required: true, placeholder: 'https://hooks.slack.com/services/...' },
        { key: 'channel', label: 'Channel (optional)', type: 'text', required: false, placeholder: '#security-alerts' },
      ],
    },
    {
      id: 'discord',
      name: 'Discord',
      description: 'Send alerts to Discord channels via webhooks',
      type: 'chat',
      icon: 'discord',
      configFields: [
        { key: 'webhookUrl', label: 'Webhook URL', type: 'url', required: true, placeholder: 'https://discord.com/api/webhooks/...' },
      ],
    },
    {
      id: 'teams',
      name: 'Microsoft Teams',
      description: 'Send alerts to Microsoft Teams channels',
      type: 'chat',
      icon: 'teams',
      configFields: [
        { key: 'webhookUrl', label: 'Incoming Webhook URL', type: 'url', required: true, placeholder: 'https://outlook.office.com/webhook/...' },
      ],
    },
    {
      id: 'telegram',
      name: 'Telegram',
      description: 'Send alerts via Telegram bot',
      type: 'chat',
      icon: 'telegram',
      configFields: [
        { key: 'botToken', label: 'Bot Token', type: 'password', required: true, placeholder: '123456:ABC-DEF...' },
        { key: 'chatId', label: 'Chat ID', type: 'text', required: true, placeholder: '-1001234567890' },
      ],
    },
    {
      id: 'mattermost',
      name: 'Mattermost',
      description: 'Send alerts to Mattermost (open-source Slack alternative)',
      type: 'chat',
      icon: 'mattermost',
      configFields: [
        { key: 'webhookUrl', label: 'Incoming Webhook URL', type: 'url', required: true, placeholder: 'https://your-mattermost.com/hooks/...' },
      ],
    },
    {
      id: 'email_smtp',
      name: 'Email (SendGrid)',
      description: 'Send email alerts via SendGrid (uses platform SENDGRID_API_KEY)',
      type: 'email',
      icon: 'mail',
      configFields: [
        { key: 'from', label: 'From Address', type: 'email', required: true, placeholder: 'alerts@yourdomain.com' },
        { key: 'to', label: 'To Addresses (comma-separated)', type: 'text', required: true, placeholder: 'admin@example.com, soc@example.com' },
      ],
    },
    {
      id: 'custom_webhook',
      name: 'Custom Webhook',
      description: 'Send alerts to any HTTP endpoint',
      type: 'notification',
      icon: 'webhook',
      configFields: [
        { key: 'webhookUrl', label: 'Webhook URL', type: 'url', required: true, placeholder: 'https://your-api.com/webhook' },
        { key: 'method', label: 'HTTP Method', type: 'select', required: false, options: ['POST', 'PUT'], defaultValue: 'POST' },
        { key: 'authHeader', label: 'Authorization Header', type: 'password', required: false, placeholder: 'Bearer token...' },
      ],
    },
    {
      id: 'pagerduty',
      name: 'PagerDuty',
      description: 'Create incidents in PagerDuty for on-call alerting',
      type: 'notification',
      icon: 'pagerduty',
      configFields: [
        { key: 'routingKey', label: 'Integration/Routing Key', type: 'password', required: true, placeholder: 'Your Events API v2 routing key' },
      ],
    },
    {
      id: 'opsgenie',
      name: 'OpsGenie',
      description: 'Create alerts in Atlassian OpsGenie',
      type: 'notification',
      icon: 'opsgenie',
      configFields: [
        { key: 'apiKey', label: 'API Key', type: 'password', required: true, placeholder: 'Your OpsGenie API key' },
      ],
    },
    {
      id: 'servicenow',
      name: 'ServiceNow',
      description: 'Create incidents in ServiceNow ITSM',
      type: 'ticketing',
      icon: 'servicenow',
      configFields: [
        { key: 'instanceUrl', label: 'Instance URL', type: 'url', required: true, placeholder: 'https://your-instance.service-now.com' },
        { key: 'username', label: 'Username', type: 'text', required: true },
        { key: 'password', label: 'Password', type: 'password', required: true },
        // Two-way sync (docs/CONFIGURATION.md → Two-way ticketing): the shared
        // secret a Business Rule presents to POST incident state back into the
        // case, and whether the leader polls open incidents as a fallback.
        { key: 'webhookToken', label: 'Inbound webhook token (status sync)', type: 'password', required: false, placeholder: 'Shared secret your Business Rule sends as ?token= or X-Webhook-Token' },
        { key: 'pollTickets', label: 'Poll open incidents for state changes', type: 'select', required: false, options: ['false', 'true'], defaultValue: 'false' },
      ],
    },
    {
      id: 'jira',
      name: 'Jira',
      description: 'Create issues in Atlassian Jira',
      type: 'ticketing',
      icon: 'jira',
      configFields: [
        { key: 'instanceUrl', label: 'Jira Cloud URL', type: 'url', required: true, placeholder: 'https://your-org.atlassian.net' },
        { key: 'email', label: 'Email', type: 'email', required: true },
        { key: 'apiToken', label: 'API Token', type: 'password', required: true },
        { key: 'projectKey', label: 'Project Key', type: 'text', required: true, placeholder: 'SEC' },
        // Two-way sync (docs/CONFIGURATION.md → Two-way ticketing): the shared
        // secret the Jira webhook presents to POST issue status back into the
        // case, and whether the leader polls open issues as a fallback.
        { key: 'webhookToken', label: 'Inbound webhook token (status sync)', type: 'password', required: false, placeholder: 'Shared secret your Jira webhook sends as ?token= or X-Webhook-Token' },
        { key: 'pollTickets', label: 'Poll open issues for status changes', type: 'select', required: false, options: ['false', 'true'], defaultValue: 'false' },
      ],
    },
    {
      id: 'ntfy',
      name: 'ntfy.sh',
      description: 'Send push notifications via ntfy (open-source)',
      type: 'notification',
      icon: 'bell',
      configFields: [
        { key: 'topic', label: 'Topic', type: 'text', required: true, placeholder: 'your-exsiem-alerts' },
        { key: 'serverUrl', label: 'Server URL (optional)', type: 'url', required: false, placeholder: 'https://ntfy.sh (default)' },
      ],
    },
  ];

  return res.json(providers);
});

function sanitizeConfig(config: Record<string, any>, provider: string): Record<string, any> {
  // 'authToken' is Twilio's full-account secret; it was previously missing here, so a
  // GET /api/integrations[/:id] returned it in cleartext to ANY authenticated tenant
  // user (incl. read-only viewers, since the GET routes are isAuthenticated-only).
  const sensitiveFields = ['password', 'botToken', 'authHeader', 'apiKey', 'apiToken', 'routingKey', 'secret', 'webhookUrl', 'token', 'authToken', 'webhookToken'];
  const sanitized = { ...config };

  for (const field of sensitiveFields) {
    if (sanitized[field]) {
      sanitized[field] = '••••••••';
    }
  }

  // Nested custom_webhook headers: mask sensitive-named header values so a secret
  // placed in a free-form header (Authorization / X-Api-Key / …) is not returned
  // in cleartext to any authenticated tenant member (incl. read-only viewers).
  if (sanitized.headers && typeof sanitized.headers === 'object' && !Array.isArray(sanitized.headers)) {
    const h: Record<string, any> = { ...sanitized.headers };
    for (const name of Object.keys(h)) {
      if (typeof h[name] === 'string' && h[name] && isSensitiveHeaderName(name)) h[name] = '••••••••';
    }
    sanitized.headers = h;
  }

  return sanitized;
}

// For chat/webhook providers the top-level apiEndpoint column IS a bearer secret
// (e.g. a Slack/Discord incoming-webhook URL embeds an unguessable token). The
// send path treats apiEndpoint as an alternative webhook target, so it must be
// masked in read responses just like config.webhookUrl — otherwise any
// authenticated tenant user (incl. viewer) could read another operator's secret.
const WEBHOOK_SECRET_PROVIDERS = new Set(['slack', 'discord', 'teams', 'mattermost', 'custom_webhook']);

// Mask the full connector row for a GET response: config secrets + the
// apiEndpoint column when the provider's endpoint is itself a credential.
function sanitizeConnector(connector: any): any {
  const out = {
    ...connector,
    config: sanitizeConfig(connector.config as Record<string, any>, connector.provider),
  };
  if (out.apiEndpoint && WEBHOOK_SECRET_PROVIDERS.has(connector.provider)) {
    out.apiEndpoint = '••••••••';
  }
  return out;
}

export default router;
