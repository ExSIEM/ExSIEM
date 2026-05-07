// INTEGRATION REQUIRED - Add to server/index.ts:
// import { registerFederatedRoutes, startFederatedPingCycle } from "./federatedSearch";
// registerFederatedRoutes(app);
// startFederatedPingCycle();

/**
 * Federated Routes — re-exports the registration helpers from federatedSearch.ts
 * so callers can import from either file.
 */
export { registerFederatedRoutes, startFederatedPingCycle, stopFederatedPingCycle } from "./federatedSearch";
