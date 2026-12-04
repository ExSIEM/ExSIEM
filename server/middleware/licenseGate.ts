import { Request, Response, NextFunction } from "express";

// ExSIEM is AGPLv3 free software (see LICENSING.md): the entire product is open
// source and there is NO feature gating in the license. Core functionality must
// work out of the box on any install — from source, Docker, or the installer —
// without a license key. The ONLY key ExSIEM issues is an optional, short-lived
// support-access grant, surfaced via /api/license/* status; it never unlocks
// features, because none are gated. The only paid offering is managed hosting on
// ExSIEM Cloud, which is metered by that infrastructure rather than by anything
// in this repository.
//
// This middleware therefore intentionally does nothing but pass through. It is
// kept as a single, documented hook point so the decision is discoverable here
// (rather than silently absent) and so any future *optional*, non-blocking
// concern can attach without reintroducing a paywall. It must never return 402
// or otherwise block a request based on license state.
export async function licenseGate(
  _req: Request,
  _res: Response,
  next: NextFunction
): Promise<void> {
  next();
}
