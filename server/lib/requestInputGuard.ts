/**
 * A request for something that does not exist is a 404, not a 500 — and not a 200.
 *
 * Found by asking every route for an id that is not one (2026-12-26): each of
 * the server's 1,305 routes that takes a path parameter was sent
 * `nosuch-id-000` and an all-zero UUID.
 *
 *   32 routes answered HTTP 500. The id column is a uuid; PostgreSQL refused the
 *   text ("invalid input syntax for type uuid", SQLSTATE 22P02) and each
 *   handler's catch-all turned that into "Internal server error" — an error
 *   log line, a requestId and a slow-page alert for a mistyped URL.
 *   (azure/cloudtrail/edr collectors, file-watch sources, firewall connectors,
 *   scheduled reports, both data-export kinds, AI-agent revocations.)
 *
 *   One of them, POST /api/cloudtrail-collectors/:id/poll, answered 502 with
 *   the SQL statement in the body.
 *
 *   Five answered 200 for a thing that was not there: a breach assessment was
 *   CREATED for a non-existent offense, a narrative was "queued", an
 *   investigation was started and stored as failed, a maintenance alert was
 *   "acknowledged".
 *
 * Two pieces live here.
 *
 * 1. `trackRequestInput` + `observeMalformedInput`: the database driver is
 *    watched for SQLSTATE 22P02 (a value that is not valid for its column's
 *    type) and 22003 (a number out of range). When a request that carries a
 *    path parameter that is not id-shaped ends in a 5xx after one of those,
 *    the response is a 404. The handler's own log line is untouched; nothing is
 *    hidden from the operator — the client just stops being told the server
 *    failed when the URL was wrong. A 5xx with no such database error behind it
 *    is left exactly as it was.
 *
 * 2. `ownedRowExists`: one place to ask "is there such an offense / alert for
 *    this tenant" before acting on it.
 *
 * tests/a-missing-thing-is-a-404.test.ts; tests/no-route-fails-on-a-bad-id.test.ts
 * asks every route.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import type { Request, Response, NextFunction } from "express";

type Store = { malformed: boolean };
const requestInput = new AsyncLocalStorage<Store>();

/** Express middleware: open the per-request record the driver observer writes to. */
export function trackRequestInput(_req: Request, _res: Response, next: NextFunction): void {
  requestInput.run({ malformed: false }, () => next());
}

const MALFORMED_SQLSTATES = new Set(["22P02", "22003"]);

/** True for a driver error that means "this value is not valid for that column". */
export function isMalformedInputError(err: unknown): boolean {
  const e = err as any;
  return MALFORMED_SQLSTATES.has(String(e?.code ?? "")) || MALFORMED_SQLSTATES.has(String(e?.cause?.code ?? ""));
}

const OBSERVED = Symbol.for("exsiem.malformedInputObserved");
/**
 * Watch every query of the `pg` driver for a malformed-input error. The record
 * is captured when the query is ISSUED — the driver's callbacks do not carry
 * the caller's async context — and marked when the query fails. Both entry
 * points are watched: `pool.query` checks a client out inside the pool's own
 * callback, so by the time it reaches `client.query` the caller's context is
 * gone.
 */
export function observeMalformedInput(pgModule: { Client: { prototype: any }; Pool?: { prototype: any } }): void {
  for (const proto of [pgModule.Client.prototype, pgModule.Pool?.prototype]) {
    // Installed once per prototype: the wrapper carries a marker, so a second call is a no-op.
    if (!proto || typeof proto.query !== "function" || proto.query[OBSERVED]) continue;
    const original = proto.query;
    proto.query = function patchedQuery(this: unknown, ...args: any[]) {
      const store = requestInput.getStore();
      if (!store) return original.apply(this, args);
      const last = args[args.length - 1];
      if (typeof last === "function") {
        args[args.length - 1] = function (this: unknown, err: unknown, ...rest: unknown[]) {
          if (err && isMalformedInputError(err)) store.malformed = true;
          return last.call(this, err, ...rest);
        };
        return original.apply(this, args);
      }
      const out = original.apply(this, args);
      if (out && typeof out.then === "function") out.then(undefined, (err: unknown) => { if (isMalformedInputError(err)) store.malformed = true; });
      return out;
    };
    proto.query[OBSERVED] = true;
  }
}

const ID_SHAPED = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d{1,18})$/i;

/**
 * Should this 5xx be a 404? Only when the database refused a value as
 * malformed during this request AND the request carries a path parameter that
 * is not shaped like an id — i.e. the malformed value is the URL's.
 */
export function shouldAnswerNotFound(req: Request, statusCode: number): boolean {
  if (statusCode < 500 || requestInput.getStore()?.malformed !== true) return false;
  const params = Object.values((req.params ?? {}) as Record<string, unknown>);
  return params.some((v) => typeof v === "string" && !ID_SHAPED.test(v));
}

/** Text that is a database statement or driver failure, which no client should be sent. */
export function looksLikeSqlLeak(s: unknown): boolean {
  return typeof s === "string" && (/\bFailed query:/i.test(s) || /\b(?:SELECT|INSERT INTO|UPDATE|DELETE FROM)\b[\s\S]{0,400}\b(?:FROM|VALUES|SET|WHERE)\b/.test(s) || /\binvalid input syntax for type\b/i.test(s));
}

const OWNED_TABLES = { offenses: "offenses", alerts: "alerts" } as const;

/**
 * Is there a row with this id in `table` for this tenant? False for an id the
 * column cannot hold, and for another tenant's row — the caller answers 404
 * for both, so existence in another tenant is not disclosed.
 */
export async function ownedRowExists(table: keyof typeof OWNED_TABLES, id: unknown, tenantId: unknown): Promise<boolean> {
  if (typeof id !== "string" || id.length === 0 || id.length > 128 || typeof tenantId !== "string" || !tenantId) return false;
  const { db } = await import("../db");
  const { sql } = await import("drizzle-orm");
  try {
    const res: any = await db.execute(sql`SELECT 1 FROM ${sql.raw(OWNED_TABLES[table])} WHERE id = ${id} AND tenant_id = ${tenantId} LIMIT 1`);
    return ((res.rows ?? res) as unknown[]).length > 0;
  } catch (err) {
    if (isMalformedInputError(err)) return false;
    throw err;
  }
}
