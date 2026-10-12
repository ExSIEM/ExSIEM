/**
 * Readiness, deployment shape, team invitations and listener addresses —
 * the first-run surface the setup wizard and the dashboard read.
 *
 *   GET  /api/setup/readiness           the tenant's readiness report (server/readiness.ts)
 *   POST /api/setup/readiness/recheck   recompute now (admin)
 *   GET  /api/deployment-shape          single organisation or managed clients (ADM-07)
 *   PUT  /api/deployment-shape          set it (admin)
 *   POST /api/onboarding/invite         create a team member with a one-time password (ADM-09)
 *   GET  /api/log-sources/listeners     where THIS install listens, for activation snippets (ADM-02)
 *
 * #StumpIndustriesLLC;)
 */
import type { Express, Request, Response } from "express";
import crypto from "node:crypto";
import { db } from "./db";
import { sql, eq } from "drizzle-orm";
import { users } from "@shared/schema";
import { isAuthenticated } from "./auth";
import { requireAdmin, roleAtLeast, effectiveRoleFor } from "./rbac";
import { apiLimiter, enforceTenantIsolation, auditLog, SecurityEvents, requestTenantId } from "./security";
import { computeReadiness, invalidateReadiness } from "./readiness";
import { hashPassword } from "./localAuth";
import { validatePasswordStrength } from "./passwordPolicy";
import { isEmailConfigured, sendInviteEmail } from "./emailService";
import { resolveInstallerBaseUrl } from "./lib/installerBaseUrl";
import { createChildLogger } from "./logger";

const log = createChildLogger("readiness-routes");

export type DeploymentShape = "single_org" | "mssp" | "unset";
const SHAPE_KEY = "deployment_shape";

export async function getDeploymentShape(): Promise<{ shape: DeploymentShape; tenantCount: number }> {
  let shape: DeploymentShape = "unset";
  let tenantCount = 1;
  try {
    const r: any = await db.execute(sql`SELECT value FROM system_settings WHERE key = ${SHAPE_KEY} LIMIT 1`);
    const v = (r.rows ?? r)[0]?.value;
    if (v === "single_org" || v === "mssp") shape = v;
  } catch (e: any) {
    log.warn(`deployment shape read failed: ${e?.message ?? String(e)}`);
  }
  try {
    const t: any = await db.execute(sql`SELECT count(*)::int AS n FROM tenants`);
    tenantCount = Number((t.rows ?? t)[0]?.n ?? 1);
  } catch { /* leave 1 */ }
  return { shape, tenantCount };
}

/** A temporary password that satisfies the platform's strength policy:
 *  three words of mixed case, digits and a symbol, 20+ characters. */
export function generateTemporaryPassword(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
  const pick = (n: number) => Array.from(crypto.randomBytes(n)).map((b) => alphabet[b % alphabet.length]).join("");
  return `${pick(6)}-${pick(6)}-${pick(6)}!${crypto.randomInt(10, 99)}`;
}

export function registerReadinessRoutes(app: Express): void {
  app.get("/api/setup/readiness", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      // Own-tenant fallback for a superadmin in the all-tenants view (req.tenantId
      // is deliberately null there); the guard below only fires when there is
      // genuinely no tenant to fall back on.
      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
      const report = await computeReadiness(tenantId);
      res.set("Cache-Control", "no-store");
      res.json(report);
    } catch (e: any) {
      log.error(`GET /api/readiness failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to compute readiness" });
    }
  });

  app.post("/api/setup/readiness/recheck", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      // Own-tenant fallback for a superadmin in the all-tenants view (req.tenantId
      // is deliberately null there); the guard below only fires when there is
      // genuinely no tenant to fall back on.
      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
      invalidateReadiness(tenantId);
      const report = await computeReadiness(tenantId, { fresh: true });
      res.set("Cache-Control", "no-store");
      res.json(report);
    } catch (e: any) {
      log.error(`POST /api/readiness/recheck failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to recompute readiness" });
    }
  });

  app.get("/api/deployment-shape", apiLimiter, isAuthenticated, async (_req: Request, res: Response) => {
    try {
      res.set("Cache-Control", "no-store");
      res.json(await getDeploymentShape());
    } catch {
      res.status(500).json({ error: "Failed to read deployment shape" });
    }
  });

  app.put("/api/deployment-shape", apiLimiter, isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
    try {
      const shape = (req.body ?? {}).shape;
      if (shape !== "single_org" && shape !== "mssp") {
        return res.status(400).json({ error: 'shape must be "single_org" or "mssp"' });
      }
      await db.execute(sql`
        INSERT INTO system_settings (key, value, updated_at) VALUES (${SHAPE_KEY}, ${shape}, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`);
      auditLog(SecurityEvents.CONFIG_CHANGE, { action: "deployment_shape_set", shape }, req);
      res.json(await getDeploymentShape());
    } catch (e: any) {
      log.error(`PUT /api/deployment-shape failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to set deployment shape" });
    }
  });

  // Team invitation from the setup wizard. Creates the account with a
  // one-time temporary password. If outbound email is configured the password
  // travels by email and never appears in the response; otherwise it is
  // returned ONCE to the administrator, who hands it over, and the response
  // says so — the product never pretends an email went out.
  app.post("/api/onboarding/invite", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      // Own-tenant fallback for a superadmin in the all-tenants view (req.tenantId
      // is deliberately null there); the guard below only fires when there is
      // genuinely no tenant to fall back on.
      const tenantId = requestTenantId(req);
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
      const body = (req.body ?? {}) as { email?: unknown; role?: unknown; firstName?: unknown; lastName?: unknown };
      const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
      if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ error: "A valid email address is required" });
      }
      const role = typeof body.role === "string" && body.role ? body.role : "analyst";
      if (!["viewer", "analyst", "content_developer", "admin"].includes(role)) {
        return res.status(400).json({ error: "role must be viewer, analyst, content_developer or admin" });
      }
      if (!roleAtLeast(effectiveRoleFor(req), role as any)) {
        return res.status(403).json({ error: `You cannot invite a user with role '${role}' — it exceeds your own role.` });
      }
      const firstName = typeof body.firstName === "string" ? body.firstName.trim().slice(0, 100) : null;
      const lastName = typeof body.lastName === "string" ? body.lastName.trim().slice(0, 100) : null;

      const [existing] = await db.select({ id: users.id, tenantId: users.tenantId }).from(users).where(eq(users.email, email)).limit(1);
      if (existing) {
        // Same answer whether the account is in this tenant or another one: an
        // invite must not be an oracle for who has an account where.
        return res.status(409).json({ error: "An account with that email already exists" });
      }

      let temporaryPassword = generateTemporaryPassword();
      for (let i = 0; i < 5 && validatePasswordStrength(temporaryPassword, { email, firstName: firstName ?? undefined, lastName: lastName ?? undefined }); i++) {
        temporaryPassword = generateTemporaryPassword();
      }
      const passwordHash = await hashPassword(temporaryPassword);
      const [created] = await db.insert(users).values({
        email, firstName, lastName, passwordHash, role: role as any, tenantId, isActive: true,
      } as any).returning({ id: users.id, email: users.email, role: users.role });

      let loginUrl = "/login";
      try { loginUrl = `${(await resolveInstallerBaseUrl(req)).url.replace(/\/$/, "")}/login`; } catch { /* relative */ }
      const inviter = (req.user as any)?.email ?? null;
      const emailed = isEmailConfigured()
        ? await sendInviteEmail({ to: email, firstName, invitedBy: inviter, loginUrl, temporaryPassword })
        : false;

      auditLog(SecurityEvents.CONFIG_CHANGE, {
        tenantId, action: "user_invited", invitedUserId: created.id, invitedEmail: email, role, emailed,
      }, req);
      invalidateReadiness(tenantId);
      res.status(201).json({
        id: created.id, email: created.email, role: created.role, emailed,
        ...(emailed ? {} : { temporaryPassword }),
        note: emailed
          ? "An invitation email with a one-time temporary password was sent."
          : "Outbound email is not configured (SENDGRID_API_KEY), so the temporary password is shown ONCE here — hand it to the person securely. They should change it after signing in and enable MFA.",
      });
    } catch (e: any) {
      log.error(`POST /api/onboarding/invite failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to create the invitation" });
    }
  });

  // Where this install listens. Everything here is derived from the running
  // configuration, never typed by hand: a snippet that names the wrong port is
  // worse than no snippet.
  app.get("/api/log-sources/listeners", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      let base: string | null = null;
      let host: string | null = null;
      try {
        const r = await resolveInstallerBaseUrl(req);
        base = r.url.replace(/\/$/, "");
        host = new URL(base).hostname;
      } catch (e: any) {
        log.warn(`listeners: could not resolve base URL: ${e?.message ?? String(e)}`);
      }
      const env = process.env;
      const on = (v: string | undefined, dflt = true) => v === undefined ? dflt : !/^(0|false|off|no)$/i.test(v);
      const syslogPort = parseInt(env.SYSLOG_PORT ?? "5514", 10) || 5514;
      // TCP has its own setting (syslogServer.ts: SYSLOG_TCP_PORT, falling back
      // to SYSLOG_PORT). This card said TCP ran on SYSLOG_PORT whatever the
      // operator had set, said Beats was off while the receiver defaults ON
      // (beatsReceiver.ts), and advertised a syslog TLS port no listener serves
      // — an operator pointed rsyslog at a port that was not open (2026-10-12).
      const syslogTcpPort = parseInt(env.SYSLOG_TCP_PORT ?? "", 10) || syslogPort;
      const listeners = {
        host,
        baseUrl: base,
        syslog: {
          enabled: on(env.SYSLOG_ENABLED),
          udp: syslogPort, tcp: syslogTcpPort,
          tls: null as number | null, // there is no syslog TLS listener; Beats over TLS is the encrypted transport
        },
        otlp: {
          http: base ? `${base}/v1/logs` : null,
          grpc: parseInt(env.OTLP_GRPC_PORT ?? "4317", 10) || 4317,
        },
        hec: { url: base ? `${base}/services/collector/event` : null, note: "Splunk HEC-compatible; authenticate with a log source's token as `Authorization: Splunk <token>`" },
        beats: { enabled: on(env.BEATS_ENABLED, true), port: parseInt(env.BEATS_PORT ?? "5044", 10) || 5044 },
        netflow: { port: parseInt(env.NETFLOW_PORT ?? "2055", 10) || 2055 },
        agent: { installUrl: base ? `${base}/api/agent/install` : null, page: "/agents" },
      };
      res.set("Cache-Control", "no-store");
      res.json(listeners);
    } catch (e: any) {
      log.error(`GET /api/log-sources/listeners failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to resolve listener addresses" });
    }
  });
}
