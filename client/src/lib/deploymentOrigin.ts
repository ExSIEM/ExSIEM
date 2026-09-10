/**
 * The origin classifier lives in `shared/` — see `shared/deploymentOrigin.ts`.
 *
 * It started here, serving the Mobile App page alone (B54-UX-006). The agent
 * installer had the identical defect and could not reuse it: `server/` cannot
 * import out of `client/src`, so the server baked whatever `Host` header the
 * download arrived with — `http://127.0.0.1:5000` when an administrator was
 * browsing on the box — into every endpoint installer, exactly the address a
 * phone had already been sent to. One classifier, two callers, no second copy
 * to drift.
 *
 * This module stays as the client-facing re-export so page imports and the
 * mobile guard test keep their path.
 */
export {
  classifyHost,
  assessMobileUrl,
  mobileDestination,
  type OriginClass,
  type MobileUrlAssessment,
} from "@shared/deploymentOrigin";
