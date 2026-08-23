# Build 62 — seven findings, all reproduced, all fixed

An external audit of Build 62 supplied a findings ledger, a remediation manifest, five
audit-only probes and a report. It shipped **no patch** and modified no source — it handed
over evidence. All seven findings were verified against the tree at 2.1101.0 and **all
seven reproduced**. Two were worse than reported. One had a wrong premise with a real defect
underneath.

The auditor's own probes were run against this tree before and after the fix. Their
before/after outputs are the strongest evidence here, so they are quoted rather than
paraphrased.

## The seven

| # | Finding | Sev | Before → after (auditor's probe) |
|---|---|---|---|
| 001 | Executive PDF prints a healthy zero posture after a telemetry failure | High | a 9,698-byte PDF → `ReportDataUnavailable: report input "alert-metrics" is unavailable` |
| 002 | PDF narrative constructs Anthropic directly, bypassing model/task ACLs | High | source-traced |
| 003 | `GET /api/security-brief` does the same | High | source-traced |
| 004 | Any scoped API key can call that route | Med | `read:logs / read:alerts / use:ai / read:ai → true` → all `false` |
| 005 | Role-table outage restores built-in admin permissions | High | `{integrationsDelete:true, usersDelete:true, aiUse:true}` → all `false` |
| 006 | Security-brief prompt embeds untrusted log categories unfenced | Med | source-traced |
| 007 | Any scoped key reads the agent fleet | Med | 12/12 `allowed:true` → 12/12 `allowed:false` |

## Worse than reported

**001 did not stop at rendering.** `POST /api/reports/executive` **cached** the fabricated
PDF for an hour and pushed it onto `reportHistory` as a completed run; `reportScheduler`
persisted the artifact, **emailed it to its recipients**, stamped `last_run_at`, and logged
`"Scheduled report completed"`. One transient database blip pinned a board-addressed
briefing for sixty minutes with a single `warn` line as the only trace.

Extracted from the real PDF the auditor's probe generated during a forced outage:

> "The overall threat landscape remained at a **manageable** level, with a 0% alert
> resolution rate and a false positive rate of 0%. Our detection infrastructure **actively
> monitored** the environment with 0 detection rules in deployment." … "The mean time to
> resolve incidents stood at **0 hours, reflecting the team's operational efficiency**." …
> "**Detection quality remains strong** with a 0% false positive rate." … "**Response
> efficiency is within acceptable range** (MTTR: 0h)."

— under a header reading *CONFIDENTIAL — FOR BOARD & EXECUTIVE REVIEW*.

The ledger also missed three inner catches that swallowed at `debug` level, producing a
*mixed* report: real alert counts printed beside a fabricated "0 detection rules active".
Those now report their own failure too.

**006's injection channel is the lowest-trust credential in the product.**
`POST /api/logs/ingest` is deliberately not behind `isAuthenticated` (remote agents have no
cookie) and `category` is unvalidated free text — `item.log?.logger ?? item.type ??
item.category` — stored in an unbounded `text` column, while its sibling `level` *is*
normalized to an enum. So an agent token or a `write:logs` key could plant an
instruction-shaped category that landed unfenced *inside* the instruction sentence handed to
the model. Not theoretical.

## The claim whose premise was wrong

The ledger framed 005 as *"a tenant-specific `admin` role had deliberately removed those
permissions"*. **That scenario is unreachable over HTTP.** Seeded roles are `isSystemRole`
and `PATCH /roles/:id` refuses them; `admin` and `superadmin` are reserved names on
`POST`/`PATCH /roles`. Reaching it requires a direct database edit.

The finding is real by a route the audit did not identify. `BUILTIN_PERMISSIONS.admin`
carries `backups:*` and `agents:*`; **neither seeder grants them** — `seedDefaultRoles.ts`
and `fullIntegrationSeeder.ts` both stop at `ai:*`. So on a **stock install with no
customization at all**, a role-table outage handed an admin two permission families their
persisted row never contained. That also falsifies the docstring claiming the built-ins
"mirror seedDefaultRoles".

This matters beyond bookkeeping: had the fix been designed around the ledger's premise, it
would have been scoped to customized roles and missed the default case entirely.

Two aggravators the audit did not state:

- **`requirePermission`'s fail-closed catch was dead code.** It commented *"On an unexpected
  error, fail CLOSED"*, but `resolvePermissions` swallowed every database error in an empty
  `catch {}`, so nothing ever propagated to it. The guarantee was written down and not
  delivered.
- **The fabricated permission set was cached for 30 seconds**, turning a momentary blip into
  a fixed window of elevated privilege across subsequent healthy requests. Worse,
  `invalidatePermissionCache()` runs on every role edit — so the moment an operator tightens
  a role is the moment the cache empties and the next request re-resolves against a possibly
  unavailable table.

## What was changed

- **`server/rbac.ts`** — `resolvePermissions` returns a three-state resolution
  (`resolved` / `builtin` / `unavailable`) modelled on `server/aiAclState.ts`. `builtin` is
  kept: a query that *succeeded and found no row* is the documented backward-compatibility
  contract. `unavailable` denies and is **never cached**. `requirePermission` answers **503**
  for `unavailable` and keeps **403** for a genuine denial, so an operator can tell an outage
  from a misconfigured role. The null-`tenantId` branch gained a tenant predicate — without
  one it could select an arbitrary other tenant's role row.
- **`server/reportGenerator.ts`** — `ReportDataUnavailable` (mirroring `RiskDataUnavailable`)
  naming the failed input; every zero fallback removed; the narrative routed through
  `aiModelProvider.chat` under the existing `report_generation` task type, carrying the
  initiating user. The Anthropic SDK import is gone.
- **`server/routes.ts`** — the security brief routed through the same chokepoint with the
  authenticated user (it never read `req.user` at all); its prompt clamped, bounded,
  JSON-serialized and fenced in `<UNTRUSTED_DATA>`, reusing `clampPromptField` from
  `reportGenerator`; `period` constrained to the three windows the route implements; 503
  branches on all three report routes.
- **`server/reportScheduler.ts`** — withholds the artifact and the email and logs
  `WITHHELD` rather than `completed`.
- **`server/apiKeyService.ts`** — a new `read:agents` scope and read rules for the fleet and
  the brief.

## Two deliberate non-changes

**No `manage:agents` scope was added.** Nothing would enforce it on the agent write paths,
and an advertised-but-unenforced scope is precisely the cosmetic-scope defect this file has
been fixed for twice. Fleet reads accept `read:agents` or `manage:config`.

**The seeders were not widened to match `BUILTIN_PERMISSIONS`.** Reconciling them would make
the divergence disappear and ratify the expansion. The built-in set is now reachable only for
an affirmatively established absence of a row, and `tests/rbac-fails-closed.test.ts` asserts
the seeded admin still does not carry `backups:*` / `agents:*` — so a future silent widening
turns that gate red.

## A gate that had encoded the bypass as the design

`tests/ai-budget-gating.test.ts` searched for `messages.create` and anchored the brief's
window on the literal model id `claude-haiku-4-5-20251001`. It required the manual
`isOverBudget` / `recordUsage` pair around each direct SDK call, and closed with *"Both
platform-key AI callsites now respect (and count toward) the tenant budget"* — accepting a
platform-key callsite as the design and bolting cost accounting onto it.

So it passed for as long as both routes bypassed every model and task ACL in the product,
and it would have gone **red** the moment they were routed correctly. It now asserts the
property — neither callsite reaches a model except through a budget-governed chokepoint, and
no direct-SDK escape hatch exists — rather than the shape of the code.

That is the second time in two releases a gate broke because it pinned an implementation
instead of an invariant. It is worth stating as a rule: **when a gate goes red on a fix, ask
which of the two is wrong before changing either.**

## Blast radius

The API-key changes affect only key-authenticated `GET`/`HEAD` requests. Sessions are
untouched, and an unrestricted key (no scopes) or an `admin`-scoped key is unaffected. But a
key currently scoped `read:logs` that polls `/api/agents` or `/api/security-brief` **will now
receive 403** — a deliberate tightening, the same trade accepted when the AI read floor was
closed in 2.1101.0.

## Suite

Full 676-file suite against live Postgres 16 with `npm run build` first. The three tests the
audit classified as environment-limited — `deb-postinst-failure-semantics`,
`ingest-node-live-acceptance`, `multinode-connection-exhaustion` — pass here, as they did
last release; that classification reflects their runner, not the code.
`backup-truncation-surfacing` remains **pre-existing and out of scope**: it fails identically
on `edfb634`, well before this work, and nothing here touches `server/backupService.ts`.
