/**
 * Row-level security, the application half: which tenants the CURRENT request
 * may see, and a database pool that tells PostgreSQL so.
 *
 * Tenant isolation in ExSIEM is a `WHERE tenant_id = …` that each of some
 * 1,250 routes has to remember. This is the layer underneath for the day one
 * forgets: when EXSIEM_ROW_SECURITY=enforce, a query made while serving a
 * tenant-scoped request runs as a database role (`exsiem_scoped`) that
 * PostgreSQL itself confines to that request's tenants (server/rowSecurity.ts
 * installs the role and the policies). A handler with no tenant predicate at
 * all then returns its own tenant's rows instead of everyone's.
 *
 * WHAT IS NOT TOUCHED, by construction. A query with no request behind it —
 * ingest, the correlation engine, schedulers, migrations, COPY — runs as the
 * owning role exactly as before: no policy applies to it, and it pays nothing.
 * (PostgreSQL refuses COPY FROM into a table whose policies apply to the
 * caller, so confining the owner was never an option for a SIEM.)
 *
 * HOW THE SCOPE IS KNOWN. enforceTenantIsolation binds the request to the
 * async context; the scope is computed when a query is MADE, not when the
 * request arrived, because a request's tenant view can narrow while it is
 * being served. No scope (the superadmin all-tenants view, or a route that
 * never ran tenant isolation) means the query runs unconfined, as it does
 * today — this layer only ever removes rows, and only from requests that
 * declared whose rows they wanted.
 *
 * FAILING CLOSED. A connection is given back to the pool only after its role
 * and scope are reset; if the reset fails the connection is destroyed, because
 * a pooled connection left confined would silently starve the next engine that
 * borrowed it. A tenant id that cannot be written into the scope safely yields
 * a scope that matches nothing.
 */
import { AsyncLocalStorage } from "async_hooks";

export const SCOPED_ROLE = "exsiem_scoped";
export const SCOPE_SETTING = "exsiem.tenant_scope";

export type RowSecurityMode = "off" | "enforce";
export function rowSecurityMode(env: NodeJS.ProcessEnv = process.env): RowSecurityMode {
  return String(env.EXSIEM_ROW_SECURITY ?? "").trim().toLowerCase() === "enforce" ? "enforce" : "off";
}

type ScopeResolver = (req: any) => string[] | null | Promise<string[] | null>;
const als = new AsyncLocalStorage<{ req: any } | { ids: string[] | null }>();
let resolver: ScopeResolver = () => null;

/** How a request's visible tenants are derived. Set once, by the module that owns tenant isolation. */
export function setRowScopeResolver(fn: ScopeResolver): void { resolver = fn; }

/**
 * Run the rest of a request's middleware chain bound to `req`. Called by
 * enforceTenantIsolation with `next`.
 *
 * `run`, not `enterWith`: enterWith marks the CURRENT execution context, which
 * outlives the request — the gate caught the binding of one call still in force
 * for unrelated code afterwards, and on a keep-alive socket that is the next
 * request, which may be a login or an ingest post that never resolves a tenant
 * of its own and would have run confined to someone else's.
 */
export function runBoundToRequest<T>(req: any, fn: () => T): T { return als.run({ req }, fn); }

/** Run `fn` confined to `ids` (null: unconfined). For code with no request, and for tests. */
export function runWithRowScope<T>(ids: string[] | null, fn: () => T): T { return als.run({ ids }, fn); }

const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$/;
/** A scope that no tenant id can equal. */
export const SCOPE_NOTHING = "!";

/** True when the current code runs for a bound request or inside runWithRowScope — the cheap check the pool makes first. */
export function rowScopeBound(): boolean { return als.getStore() !== undefined; }

/**
 * The current scope as the setting's value — comma-separated ids — or null
 * when unconfined. Asynchronous because a request's scope includes its place
 * in the tenant hierarchy, which may have to be read; that read is itself made
 * unconfined (see the resolver in server/tenantScope.ts), or it would wait on
 * its own answer.
 */
export async function currentRowScope(): Promise<string | null> {
  const store = als.getStore();
  if (!store) return null;
  const ids = "req" in store ? await resolver(store.req) : store.ids;
  if (ids === null || ids === undefined) return null;
  if (ids.length === 0 || ids.some((id) => typeof id !== "string" || !SAFE_ID.test(id))) return SCOPE_NOTHING;
  return [...new Set(ids)].join(",");
}

const _stats = { scoped: 0, unscopedPassthrough: 0, schemaPassthrough: 0, destroyed: 0 };
export function rowSecurityStats(): { scoped: number; unscopedPassthrough: number; schemaPassthrough: number; destroyed: number } { return { ..._stats }; }

// The leading keyword decides, and a request cannot choose it: every query text
// here is written in server/, with values passed as parameters.
const SCHEMA_STATEMENT = /^(?:\s|--[^\n]*\n|\/\*[\s\S]*?\*\/)*(?:CREATE|ALTER|DROP|TRUNCATE|GRANT|REVOKE|COMMENT|REINDEX|VACUUM|ANALYZE|CLUSTER|REFRESH|LISTEN|UNLISTEN|NOTIFY)\b/i;

const ENTER = `SELECT set_config('role', '${SCOPED_ROLE}', false), set_config('${SCOPE_SETTING}', $1, false)`;
const LEAVE = `RESET ROLE; RESET ${SCOPE_SETTING}`;

async function leave(client: any): Promise<boolean> {
  try { await client.query(LEAVE); return true; }
  catch { _stats.destroyed++; return false; }
}

/**
 * Make a pg Pool confine the queries of scoped requests. Idempotent. Only the
 * promise forms are confined — a callback-style or stream query has no place to
 * hang the reset on, so it runs as before and is counted, not hidden.
 */
export function confinePool(pool: any, onError: (msg: string) => void = () => {}): void {
  if (!pool || pool.__exsiemRowSecurity) return;
  pool.__exsiemRowSecurity = true;
  const origQuery = pool.query.bind(pool);
  const origConnect = pool.connect.bind(pool);

  pool.query = function (...args: any[]) {
    // Nothing bound: ingest, engines, boot. Straight through, synchronously,
    // exactly as an unwrapped pool.
    if (!rowScopeBound()) return origQuery(...args);
    const first = args[0];
    const callbackStyle = typeof args[args.length - 1] === "function";
    const submittable = first && typeof first === "object" && typeof first.submit === "function";
    if (callbackStyle || submittable) { _stats.unscopedPassthrough++; return origQuery(...args); }
    // Schema statements run as the owner: the scoped role owns nothing and may
    // not create, and a statement that defines a table reads no tenant's rows.
    // (Modules create their own tables on first use, sometimes mid-request.)
    const text = typeof first === "string" ? first : typeof first?.text === "string" ? first.text : "";
    if (SCHEMA_STATEMENT.test(text)) { _stats.schemaPassthrough++; return origQuery(...args); }
    return (async () => {
      const scope = await currentRowScope();
      if (scope === null) return origQuery(...args);
      const client = await origConnect();
      try {
        await client.query(ENTER, [scope]);
        _stats.scoped++;
        return await client.query(...args);
      } finally {
        const ok = await leave(client);
        if (!ok) onError("a scoped connection could not be reset and was destroyed");
        client.release(ok ? undefined : true);
      }
    })();
  };

  pool.connect = function (...args: any[]) {
    if (!rowScopeBound()) return origConnect(...args);
    if (typeof args[0] === "function") { _stats.unscopedPassthrough++; return origConnect(...args); }
    return (async () => {
      const scope = await currentRowScope();
      if (scope === null) return origConnect();
      const client = await origConnect();
      try { await client.query(ENTER, [scope]); }
      catch (e) { client.release(true); _stats.destroyed++; throw e; }
      _stats.scoped++;
      const release = client.release.bind(client);
      // release() is synchronous in pg's contract; the reset rides ahead of it
      // on the same connection, and the connection is only pooled again once
      // the reset has succeeded.
      client.release = (err?: any) => {
        client.release = release;
        if (err) { release(err); return; }
        leave(client).then((ok) => { if (!ok) onError("a scoped connection could not be reset and was destroyed"); release(ok ? undefined : true); },
          () => release(true));
      };
      return client;
    })();
  };
}
