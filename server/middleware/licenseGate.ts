import { Request, Response, NextFunction } from "express";

// ExSIEM is GPLv2 free software (see LICENSING.md): the entire product is open
// source and there is NO feature gating in the license. Core functionality must
// work out of the box on any install — from source, Docker, or the installer —
// without a license key. A key only conveys optional ExSIEM Cloud / Support
// entitlements, surfaced via /api/license/* status; it never unlocks features.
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
