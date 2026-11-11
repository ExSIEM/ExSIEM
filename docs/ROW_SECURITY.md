# Row-level security (opt-in)

`EXSIEM_ROW_SECURITY=enforce` — **off by default.**

Tenant isolation in ExSIEM is a `WHERE tenant_id = …` that every route has to write. Row-level
security is a second layer underneath it, enforced by PostgreSQL: while a tenant-scoped request is being
served, its queries run as a database role that can only see and write that request's tenants. A handler
that forgets its tenant predicate then returns its own tenant's rows — not everybody's.

It is opt-in because it has been exercised against part of the route suite, not all of it. Read
[what has and has not been verified](#what-has-and-has-not-been-verified) before turning it on for
customers.

## What it does

- Creates a role `exsiem_scoped` (no login) and, on every table with a `tenant_id` column, a policy for
  that role: a row is visible, and may be inserted, updated or deleted, when its tenant is in the
  request's scope or it belongs to no tenant (`tenant_id IS NULL`).
- For each query made while serving a request that went through tenant isolation, the connection
  switches to that role with the request's scope, runs the query, and switches back before it returns to
  the pool. A connection whose reset fails is destroyed, never reused.
- The scope is the tenant the request resolved to (or the tenants of an aggregated view), plus its place
  in the tenant hierarchy: its **ancestors** — a child reads the rules and playbooks its parents publish
  to it, and those rows carry the parent's id — and its **descendants** — a parent's own pages count and
  name what is below it. A parent may already switch into any tenant below it, so this exposes nothing
  the hierarchy has not granted. **Sibling tenants and unrelated tenants are never in scope**: two
  customers of the same provider do not see each other.
- A cross-tenant sweep (Log Search → Tenant Scope) runs each of its legs confined to that leg's tenant,
  whatever tenant the request itself belongs to.

## What it deliberately does not touch

- **Ingest, the correlation engine, schedulers, migrations, COPY.** Anything with no request behind it
  runs as the owning role, exactly as before. No policy applies to it and it pays no cost. (PostgreSQL
  refuses `COPY FROM` into a table whose policies apply to the caller, so confining the owner is not an
  option for a SIEM.)
- **The superadmin all-tenants view**, and any route that never resolves a tenant (login, health, the
  ingest endpoints): unconfined, as today.
- **Schema statements issued mid-request** (`CREATE TABLE IF NOT EXISTS …` by a module on first use) run
  as the owner; the confined role owns nothing and may not create.
- **`tenant_parent_links`.** A parent tenant's administrator links a child by writing the child's row
  from a request scoped to the parent; that table describes a relationship between two tenants, not data
  owned by one. It carries no policy. (Found by the survey below.)
- **ClickHouse and the cold tier.** This is PostgreSQL only. Events that have moved to ClickHouse or to
  Parquet objects are isolated by the application alone.

## What it is not

- Not a substitute for the application's checks. It narrows the damage of a missing predicate; it does
  not decide roles, permissions or which tenant a user may switch into.
- Not protection against someone who can run SQL as the application's own database role. That role owns
  the tables and is not confined.
- Writes into an **ancestor's or a descendant's** rows are allowed by the policy (the scope is one set
  for reads and writes). The application's own checks still decide them.

## Turning it on

1. Set `EXSIEM_ROW_SECURITY=enforce` and restart. At boot ExSIEM creates the role, the grants and the
   policies (only on tables that lack them, so a later restart does no schema work) and refuses to start
   if it cannot, saying why.
2. If the application's database account may not create roles (a from-source install where you ran
   `CREATE USER exsiem` yourself), the refusal prints the two statements a PostgreSQL superuser must
   run once:
   ```sql
   CREATE ROLE exsiem_scoped NOLOGIN;
   GRANT exsiem_scoped TO exsiem;      -- your application role
   ```
3. Other database roles you have created yourself (a read-only reporting user, for example) are **not**
   covered by the policy and will see no rows in tenant tables once row security is enabled on them.
   Grant them `BYPASSRLS`, or add a policy of your own, before you switch this on.

To turn it off, unset the variable and restart; the policies stay installed and are inert (nothing
switches to the confined role). To remove them, run `uninstallRowSecurity()` from `server/rowSecurity.ts`.

Not supported on the Neon serverless driver (it has no session to hold a role); ExSIEM logs an error and
runs unconfined there.

## Cost

Measured once, on a 300,000-row scratch table on the development machine — a sanity check, not a
benchmark:

| | No row security | Policy, scope read once per statement | Policy, scope read per row (first attempt) |
|---|---|---|---|
| Full scan with a `LIKE` filter | 28–34 ms | 26–27 ms | 51–106 ms |
| Indexed tenant query | 8 ms | 6–10 ms | 10–11 ms |

The shipped policy reads the scope once per statement (a scalar subquery). Every confined query also
costs two extra round trips on its connection (enter and leave the role). Ingest is not confined, so
none of this applies to it. **No end-to-end figure — requests per second with enforcement on — has been
measured.**

## What has and has not been verified

Verified, against a local PostgreSQL 16:

- `tests/row-security-live.test.ts` — a scoped query with no tenant predicate sees one tenant; it cannot
  insert for, change, delete or hand a row to another tenant; the pool is never left confined, including
  after a failed query and a rolled-back transaction; the scope follows a request through the real
  `enforceTenantIsolation`; every tenant table carries the policy or is exempt with a stated reason.
- A survey of **284 of the suite's 855 database-backed tests**, run with enforcement on: the 114 that
  exercise tenant boundaries (hierarchy, aggregated views, tenant switching) and a random 170 of the
  rest. It found three things enforcement broke, all fixed and now in the gate above:
  1. a parent tenant could not link a child (`tenant_parent_links`, exempt as described);
  2. a parent's pages could not count or name its children, and a child lost its inherited content
     while the hierarchy cache was cold (the scope now includes ancestors and descendants, read on
     demand);
  3. a cross-tenant sweep returned zero for every tenant but the caller's (each leg now runs in its
     own tenant's scope).
  With those fixed, no test in the survey fails only under enforcement. Two cannot run on the
  development machine in either mode (one needs a browser, one a production build). Seven failed in
  the last five-way-parallel pass and passed on their own in both modes.

Not verified:

- **The other 571 database-backed tests under enforcement.** The survey found three legitimate
  cross-tenant reads in 284 tests; it is reasonable to expect more in the rest. A route that reads
  another tenant's rows inside a tenant-scoped request and is not covered would return fewer rows with
  enforcement on, **silently**.
- The console in a browser with enforcement on.
- Throughput or latency of the API with enforcement on.
- Multi-node and read-replica deployments (the replica pool is confined too, but was not exercised).

Until those are done, treat this as a hardening option to trial on a staging tenant, not a default.
