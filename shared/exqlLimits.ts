/**
 * The one ExQL query-length limit, shared by the client and the server.
 *
 * There used to be three: both Log Search textareas and the ExQL Explorer
 * accepted 8,000 characters, POST /api/logs/ai-search refused anything over
 * 2,000, and the engine refused anything over 4,000 — so an analyst could
 * type a query the page accepted and the route or the engine then threw back,
 * at a boundary nothing on the page named. One number, read by all of them:
 * the textareas cannot accept what the engine will not run.
 *
 * #StumpIndustriesLLC;)
 */
export const EXQL_MAX_QUERY_CHARS = 4000;
