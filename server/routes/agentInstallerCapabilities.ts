/**
 * GET /api/agents/installer-capabilities — what this server can build for the
 * Agents page, and the address it would bake in.
 *
 * The address is resolved exactly as the download routes resolve it, so the
 * dialog can SHOW it before anyone runs the file on an endpoint. Silence here
 * is what let http://127.0.0.1:5000 reach a fleet: the operator had no way to
 * see the value until an agent failed. windowsExe is the one the page leads
 * with, so it is reported first: it needs only what ships with ExSIEM plus the
 * official node.exe (public, checksum-verified, cached after the first build)
 * — no release asset, no msitools, no Windows machine.
 *
 * Moved out of server/routes.ts unchanged (module-size ratchet); registered
 * from registerRoutes at the same position, before GET /api/agents/:id.
 *
 * #StumpIndustriesLLC;)
 */

import type { Express, Request, Response } from "express";
import { windowsMsiCapability } from "../agentMsi";
import { isAuthenticated } from "../auth";
import { InstallerBaseUrlError, resolveInstallerBaseUrl, type ResolvedInstallerBaseUrl } from "../lib/installerBaseUrl";
import { resolveRequestedServerTrust } from "../lib/serverTrustAnchor";
import { createChildLogger } from "../logger";
import { apiLimiter, enforceTenantIsolation } from "../security";

const routeLog = createChildLogger("routes:agent-installer-capabilities");

type ServerAddress =
  | (Omit<ResolvedInstallerBaseUrl, "candidates"> & { candidates: ResolvedInstallerBaseUrl["candidates"] })
  | { error: string; guidance: string[]; candidates: ResolvedInstallerBaseUrl["candidates"] };

export function registerAgentInstallerCapabilitiesRoute(app: Express): void {
  // `void (async () => …)()`: the handler answers on every path, and a file
  // outside the lint baseline is held to zero findings (no-misused-promises).
  app.get("/api/agents/installer-capabilities", isAuthenticated, apiLimiter, enforceTenantIsolation, (req: Request, res: Response) => { void (async () => {
    res.setHeader("Cache-Control", "no-store");
    let serverAddress: ServerAddress;
    try {
      serverAddress = await resolveInstallerBaseUrl(req);
    } catch (e: any) {
      if (!(e instanceof InstallerBaseUrlError)) {
        routeLog.error(`installer address resolution failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
        return res.status(500).json({ error: "Failed to resolve the installer address" });
      }
      serverAddress = { error: e.message, guidance: e.guidance, candidates: e.candidates };
    }
    try {
      const { exeToolingAvailable } = await import("../agentExe");
      const exe = exeToolingAvailable();
      // What the Windows installers will carry to trust that address — shown
      // beside it, so an operator sees "the agent will verify the server
      // against its self-signed certificate" (or what to set) BEFORE an
      // endpoint fails its first handshake. Same resolver the downloads use;
      // the certificate itself is not sent, only what it is. Any signed-in
      // user can call this with a forged Host, so the server connects only to
      // an address that is itself (EXSIEM-109-012).
      const trust = "url" in serverAddress ? await resolveRequestedServerTrust(serverAddress.url) : null;
      res.json({
        windowsExe: { available: exe.ok, ...(exe.reason ? { reason: exe.reason } : {}) },
        windowsMsi: windowsMsiCapability(),
        serverAddress,
        ...(trust ? {
          serverTrust: {
            mode: trust.mode, source: trust.source, summary: trust.summary,
            ...(trust.subject ? { subject: trust.subject } : {}),
            ...(trust.notAfter ? { notAfter: trust.notAfter } : {}),
            ...(trust.fingerprint ? { fingerprint: trust.fingerprint } : {}),
          },
        } : {}),
      });
    } catch (e: any) {
      routeLog.error(`installer capabilities failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to determine installer capabilities" });
    }
  })(); });
}
