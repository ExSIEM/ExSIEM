/**
 * GET /api/agents/signing-key — the server's agent signing PUBLIC key.
 *
 * This is how an endpoint learns which key to verify manifests and actions
 * against when it was not installed with one baked in: it pins the key on first
 * contact (trust-on-first-use over TLS with its API key — the same tradeoff the
 * mTLS self-enroll documents) and refuses to change it from any remote source
 * afterwards. The register and heartbeat responses carry the same descriptor
 * (`signingKey`), so this route is for an agent — or an operator's tooling —
 * that wants the key on its own.
 *
 * Agent-authenticated, like /api/agents/version and /api/agents/addons: the key
 * is public, but the route should not be an anonymous fingerprint of the
 * server. `authenticateAgent` is the closure server/routes.ts builds (Bearer
 * key → agent row, status, certificate pin); it is passed in rather than
 * imported because it only exists inside registerRoutes.
 *
 * Registered from inside registerRoutes, BEFORE GET /api/agents/:id, so the
 * literal path is never captured as an :id — the same rule /version and
 * /manifest-key follow.
 *
 * #StumpIndustriesLLC;)
 */

import type { Express, Request, RequestHandler, Response } from "express";
import { agentSigningKeyDescriptor } from "../agentSigning";

export type AuthenticateAgent = (req: Request, res: Response) => Promise<unknown | null>;

export function registerAgentSigningRoutes(
  app: Express,
  authenticateAgent: AuthenticateAgent,
  agentLimiter?: RequestHandler,
): void {
  const middleware: RequestHandler[] = agentLimiter ? [agentLimiter] : [];
  async function handle(req: Request, res: Response): Promise<void> {
    try {
      const agent = await authenticateAgent(req, res);
      if (!agent) return;
      res.json(agentSigningKeyDescriptor());
    } catch (error: any) {
      // The only way the descriptor fails is a server with no master secret,
      // which cannot sign anything either — say so rather than 500.
      res.status(503).json({ message: `Agent signing key unavailable: ${error?.message ?? String(error)}` });
    }
  }
  app.get("/api/agents/signing-key", ...middleware, (req: Request, res: Response) => { void handle(req, res); });
}
