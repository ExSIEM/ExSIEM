/**
 * Which webhook events the live detection tap publishes — one truth for the
 * server that publishes them (server/dataExportRoutes.ts) and the Data Export
 * page that offers them.
 *
 * The picker offered four events; the tap publishes one. A webhook that
 * selected only the other three was skipped with a warning in the server log
 * and nothing on the page, so an operator saw a configured, tested-green
 * webhook that never received an event. The page now says which events are
 * published, and marks a webhook that would receive nothing.
 */

/** The event the live detection tap publishes. */
export const DETECTION_EVENT = "alert.created";

/** Offered by the picker and accepted by the API, but nothing publishes them yet. */
export const UNWIRED_EVENTS: ReadonlySet<string> = new Set(["offense.created", "log.critical", "log.warning"]);

/**
 * Whether a webhook with this selection receives what the tap publishes. An
 * empty selection means everything the tap produces; the REST API's broader
 * names ("all", "alert") count as the detection event.
 */
export function webhookIsWired(events: readonly string[]): boolean {
  return events.length === 0 || events.includes(DETECTION_EVENT) || events.includes("all") || events.includes("alert");
}
