/**
 * Errors the ExQL engine raises for a query it will not guess at. Kept apart
 * from server/exqlEngine.ts (which re-exports them) so that file has room.
 */

/**
 * A `NOT <alias>:` form the parser cannot express. Thrown rather than degraded so
 * the analyst is told their exclusion was not applied — silently answering the
 * positive query is the V89-001 defect this replaces.
 */
export class ExQLUnsupportedNegationError extends Error {
  readonly code = "EXQL_UNSUPPORTED_NEGATION";
  constructor(readonly shortcut: string, readonly exqlSource: string = "logs") {
    super(`The "${shortcut}:" shortcut has no negated form — it selects a data source rather than comparing a value. Remove NOT, or exclude with an explicit "| where <field> != …" clause.`);
    this.name = "ExQLUnsupportedNegationError";
  }
}
