/**
 * Protected assets, and the containment actions held for a person because of them.
 *
 * WHY. Until this module, a containment aimed at something that must not be
 * touched casually — a domain controller, the payroll database, the CEO's
 * account — had two outcomes: it ran (the asset was not marked), or it was
 * refused outright (asset criticality `critical`, or SOAR_PROTECTED_TARGETS).
 * A refusal with no way forward is the wrong answer on the day the domain
 * controller really is the compromised machine: the analyst had to leave the
 * product to act. And the only list a tenant could edit was an environment
 * variable on the server.
 *
 * So there are two things here:
 *
 *   1. A per-tenant list — hosts, addresses or networks, and accounts — kept in
 *      the product, each entry with a note saying why it is there.
 *   2. A hold. When a containment (from a playbook, the AI investigator or an
 *      analyst's own click) lands on a protected asset it does NOT run. It is
 *      filed as a held action that names the target, why it is protected and
 *      what asked for it, and a person other than the one who asked decides.
 *      Approving runs exactly that action, once; nothing else is unlocked.
 *
 * WHAT STAYS ABSOLUTE. The SIEM's own host, ExSIEM administrator accounts and
 * anything on SOAR_PROTECTED_TARGETS are still refused with no hold — an
 * operator who put a name in that variable said "never", and a second analyst
 * should not be able to say "just this once" (server/containmentDispatch.ts).
 */
import net from "node:net";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";

const log = createChildLogger("soar:protected");

export type ProtectedKind = "host" | "ip" | "user";
export type HeldVerb = "block_ip" | "isolate_host" | "disable_user";

export interface ProtectedAsset {
  id: string; kind: ProtectedKind; value: string; note: string | null;
  createdBy: string | null; createdAt: string;
}
export interface HeldAction {
  id: string; verb: HeldVerb; target: string; protectedReason: string; actionReason: string | null;
  requestedBy: string | null; executionId: string | null; playbookName: string | null; stepName: string | null;
  status: "pending" | "approved" | "rejected" | "expired";
  decidedBy: string | null; decidedAt: string | null; decisionNote: string | null;
  outcome: { effected: boolean; via: string; detail: string } | null;
  expiresAt: string; createdAt: string;
}

/** A held action nobody decides lapses: an approval a day later is acting on stale evidence. */
export const HELD_ACTION_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_ASSETS_PER_TENANT = 2000;

const rowsOf = (r: any): any[] => (r?.rows ?? r ?? []) as any[];
const iso = (v: unknown): string => (v instanceof Date ? v : new Date(String(v))).toISOString();
const isoOrNull = (v: unknown): string | null => (v == null ? null : iso(v));

// ── The list ────────────────────────────────────────────────────────────────

/** `10.0.0.0/8`, `10.1.2.3`, `2001:db8::/32` → a normalised form, or null when it is not an address or network. */
export function normaliseIpEntry(raw: string): string | null {
  const v = raw.trim().toLowerCase();
  const [addr, bitsRaw, extra] = v.split("/");
  if (extra !== undefined) return null;
  const family = net.isIP(addr);
  if (!family) return null;
  if (bitsRaw === undefined) return addr;
  if (!/^\d{1,3}$/.test(bitsRaw)) return null;
  const bits = Number(bitsRaw);
  if (bits > (family === 4 ? 32 : 128)) return null;
  // /0 would protect every address there is — which is "never block anything",
  // and that is a policy to switch off in the playbook, not to hide in a list.
  if (bits === 0) return null;
  return `${addr}/${bits}`;
}

export function validateProtectedEntry(kind: unknown, value: unknown): { kind: ProtectedKind; value: string } | { error: string } {
  if (kind !== "host" && kind !== "ip" && kind !== "user") return { error: "kind must be host, ip or user" };
  const v = String(value ?? "").trim();
  if (!v) return { error: "a value is required" };
  if (v.length > 253) return { error: "the value is too long" };
  if (kind === "ip") {
    const n = normaliseIpEntry(v);
    return n ? { kind, value: n } : { error: "an address (10.1.2.3) or a network (10.1.0.0/16) is required; /0 is not accepted" };
  }
  if (kind === "host") {
    if (!/^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/i.test(v)) return { error: "a host name may hold letters, digits, dots, hyphens and underscores" };
    return { kind, value: v.toLowerCase() };
  }
  if (/[\s,;]/.test(v)) return { error: "one account per entry — no spaces or separators" };
  return { kind, value: v.toLowerCase() };
}

function assetOf(r: any): ProtectedAsset {
  return { id: r.id, kind: r.kind, value: r.value, note: r.note ?? null, createdBy: r.created_by ?? null, createdAt: iso(r.created_at) };
}

export async function listProtectedAssets(tenantId: string): Promise<ProtectedAsset[]> {
  return rowsOf(await db.execute(sql`
    SELECT id, kind, value, note, created_by, created_at FROM soar_protected_assets
    WHERE tenant_id = ${tenantId} ORDER BY kind, value LIMIT ${MAX_ASSETS_PER_TENANT}`)).map(assetOf);
}

export async function addProtectedAsset(
  tenantId: string, input: { kind?: unknown; value?: unknown; note?: unknown }, userId: string | null,
): Promise<{ asset: ProtectedAsset } | { error: string; status: number }> {
  const v = validateProtectedEntry(input.kind, input.value);
  if ("error" in v) return { error: v.error, status: 400 };
  const note = String(input.note ?? "").trim().slice(0, 300) || null;
  const [{ n }] = rowsOf(await db.execute(sql`SELECT count(*)::int AS n FROM soar_protected_assets WHERE tenant_id = ${tenantId}`));
  if (n >= MAX_ASSETS_PER_TENANT) return { error: `the list holds at most ${MAX_ASSETS_PER_TENANT} entries — protect a network instead of its addresses`, status: 400 };
  const inserted = rowsOf(await db.execute(sql`
    INSERT INTO soar_protected_assets (tenant_id, kind, value, note, created_by)
    VALUES (${tenantId}, ${v.kind}, ${v.value}, ${note}, ${userId})
    ON CONFLICT DO NOTHING
    RETURNING id, kind, value, note, created_by, created_at`));
  if (!inserted.length) return { error: "that entry is already on the list", status: 409 };
  log.info(`protected asset added for tenant ${tenantId}: ${v.kind} ${v.value}`);
  return { asset: assetOf(inserted[0]) };
}

export async function removeProtectedAsset(tenantId: string, id: string): Promise<boolean> {
  const gone = rowsOf(await db.execute(sql`
    DELETE FROM soar_protected_assets WHERE tenant_id = ${tenantId} AND id = ${id} RETURNING kind, value`));
  if (gone.length) log.info(`protected asset removed for tenant ${tenantId}: ${gone[0].kind} ${gone[0].value}`);
  return gone.length > 0;
}

// ── Matching ────────────────────────────────────────────────────────────────

/** `DC01.corp.example.com` and `dc01` are the same machine to the person who wrote the list. */
export function hostMatches(entry: string, target: string): boolean {
  const a = entry.toLowerCase(), b = target.toLowerCase();
  if (a === b) return true;
  if (net.isIP(a) || net.isIP(b)) return false;
  const short = (h: string) => h.split(".")[0];
  // One side bare, the other qualified: compare first labels. Two different
  // FQDNs (dc01.corp / dc01.lab) stay different.
  return (!a.includes(".") || !b.includes(".")) && short(a) === short(b);
}

/** `CORP\jsmith`, `jsmith@corp.example.com` and `jsmith` name one account. */
export function userMatches(entry: string, target: string): boolean {
  const bare = (u: string) => u.toLowerCase().replace(/^.*\\/, "").replace(/@.*$/, "");
  const a = entry.toLowerCase(), b = target.toLowerCase();
  if (a === b) return true;
  // A qualified entry protects that exact account and its bare form; a bare
  // entry protects the name in any domain.
  return bare(a) === bare(b) && (a === bare(a) || b === bare(b));
}

export function ipMatches(entry: string, target: string): boolean {
  const t = target.trim().toLowerCase();
  const family = net.isIP(t);
  if (!family) return false;
  const [addr, bits] = entry.split("/");
  const entryFamily = net.isIP(addr);
  if (!entryFamily) return false;
  const list = new net.BlockList();
  try {
    if (bits === undefined) list.addAddress(addr, entryFamily === 4 ? "ipv4" : "ipv6");
    else list.addSubnet(addr, Number(bits), entryFamily === 4 ? "ipv4" : "ipv6");
    return list.check(t, family === 4 ? "ipv4" : "ipv6");
  } catch { return false; }
}

/** The entry on this tenant's list that `target` falls under for `verb`, if any. */
export function matchProtected(assets: ProtectedAsset[], verb: HeldVerb, target: string): ProtectedAsset | null {
  const t = String(target ?? "").trim();
  if (!t) return null;
  for (const a of assets) {
    if (a.kind === "ip" && (verb === "block_ip" || verb === "isolate_host") && ipMatches(a.value, t)) return a;
    if (a.kind === "host" && (verb === "isolate_host" || verb === "block_ip") && hostMatches(a.value, t)) return a;
    if (a.kind === "user" && verb === "disable_user" && userMatches(a.value, t)) return a;
  }
  return null;
}

export async function findProtectedAsset(tenantId: string, verb: HeldVerb, target: string): Promise<ProtectedAsset | null> {
  try { return matchProtected(await listProtectedAssets(tenantId), verb, target); }
  catch (e: any) {
    // The list could not be read. Containment of an unlisted asset must not be
    // stopped by that, and a listed one is still covered by the inventory and
    // environment checks — but say so, loudly, because a protection is down.
    log.error(`protected-asset list unavailable for tenant ${tenantId}: ${e?.message ?? e}`);
    return null;
  }
}

// ── Held actions ────────────────────────────────────────────────────────────

function heldOf(r: any): HeldAction {
  const lapsed = r.status === "pending" && new Date(r.expires_at).getTime() <= Date.now();
  return {
    id: r.id, verb: r.verb, target: r.target, protectedReason: r.protected_reason, actionReason: r.action_reason ?? null,
    requestedBy: r.requested_by ?? null, executionId: r.execution_id ?? null, playbookName: r.playbook_name ?? null, stepName: r.step_name ?? null,
    status: lapsed ? "expired" : r.status,
    decidedBy: r.decided_by ?? null, decidedAt: isoOrNull(r.decided_at), decisionNote: r.decision_note ?? null,
    outcome: r.outcome ?? null, expiresAt: iso(r.expires_at), createdAt: iso(r.created_at),
  };
}

/**
 * File a containment that landed on a protected asset. A second request for
 * the same action on the same target while one is still open returns the open
 * one — twenty alerts on the domain controller are one decision, not twenty.
 */
export async function fileHeldAction(args: {
  tenantId: string; verb: HeldVerb; target: string; protectedReason: string; actionReason?: string | null;
  hostHint?: string | null; requestedBy?: string | null;
  executionId?: string | null; playbookName?: string | null; stepName?: string | null;
}): Promise<HeldAction> {
  const open = rowsOf(await db.execute(sql`
    SELECT * FROM soar_held_actions
    WHERE tenant_id = ${args.tenantId} AND verb = ${args.verb} AND lower(target) = ${args.target.toLowerCase()}
      AND status = 'pending' AND expires_at > NOW()
    ORDER BY created_at LIMIT 1`));
  if (open.length) return heldOf(open[0]);
  const expiresAt = new Date(Date.now() + HELD_ACTION_TTL_MS);
  const [row] = rowsOf(await db.execute(sql`
    INSERT INTO soar_held_actions
      (tenant_id, verb, target, protected_reason, action_reason, host_hint, requested_by, execution_id, playbook_name, step_name, expires_at)
    VALUES
      (${args.tenantId}, ${args.verb}, ${args.target}, ${args.protectedReason}, ${args.actionReason ?? null}, ${args.hostHint ?? null},
       ${args.requestedBy ?? null}, ${args.executionId ?? null}, ${args.playbookName ?? null}, ${args.stepName ?? null}, ${expiresAt})
    RETURNING *`));
  log.warn(`${args.verb} on '${args.target}' held for a person (tenant ${args.tenantId}): ${args.protectedReason}`);
  return heldOf(row);
}

/** Open holds first (oldest first), then the last few that were decided or lapsed. */
export async function listHeldActions(tenantId: string): Promise<{ open: HeldAction[]; recent: HeldAction[] }> {
  const open = rowsOf(await db.execute(sql`
    SELECT * FROM soar_held_actions WHERE tenant_id = ${tenantId} AND status = 'pending' AND expires_at > NOW()
    ORDER BY created_at LIMIT 200`)).map(heldOf);
  const recent = rowsOf(await db.execute(sql`
    SELECT * FROM soar_held_actions
    WHERE tenant_id = ${tenantId} AND (status <> 'pending' OR expires_at <= NOW()) AND created_at > NOW() - INTERVAL '7 days'
    ORDER BY coalesce(decided_at, expires_at) DESC LIMIT 20`)).map(heldOf);
  return { open, recent };
}

export type DecideResult =
  | { ok: true; action: HeldAction }
  | { ok: false; status: number; message: string };

/**
 * Approve or reject a held action.
 *
 * The claim is one UPDATE … WHERE status = 'pending', so two people approving
 * at once run the containment once. The person who asked for the action cannot
 * be the one who approves it — the same separation of duties a playbook
 * approval has — but may withdraw it (reject).
 */
export async function decideHeldAction(args: {
  tenantId: string; id: string; decision: "approve" | "reject"; userId: string | null | undefined; note?: unknown;
}): Promise<DecideResult> {
  if (!args.userId) return { ok: false, status: 401, message: "A signed-in person must decide this." };
  const found = rowsOf(await db.execute(sql`SELECT * FROM soar_held_actions WHERE tenant_id = ${args.tenantId} AND id = ${args.id}`));
  if (!found.length) return { ok: false, status: 404, message: "Held action not found" };
  const current = heldOf(found[0]);
  if (current.status !== "pending") {
    return { ok: false, status: 409, message: current.status === "expired" ? "This request lapsed without a decision. Run the action again if it is still needed." : `This was already ${current.status}.` };
  }
  if (args.decision === "approve" && current.requestedBy && current.requestedBy === args.userId) {
    return { ok: false, status: 403, message: "You asked for this action, so someone else has to approve it." };
  }
  const note = String(args.note ?? "").trim().slice(0, 500) || null;
  const next = args.decision === "approve" ? "approved" : "rejected";
  const claimed = rowsOf(await db.execute(sql`
    UPDATE soar_held_actions SET status = ${next}, decided_by = ${args.userId}, decided_at = NOW(), decision_note = ${note}
    WHERE tenant_id = ${args.tenantId} AND id = ${args.id} AND status = 'pending' AND expires_at > NOW()
    RETURNING *`));
  if (!claimed.length) return { ok: false, status: 409, message: "Someone else decided this a moment ago." };
  if (args.decision === "reject") {
    log.info(`held ${current.verb} on '${current.target}' rejected by ${args.userId}`);
    return { ok: true, action: heldOf(claimed[0]) };
  }

  // Approved: run exactly this action, once, with the override named.
  let outcome: { effected: boolean; via: string; detail: string };
  try {
    const { dispatchContainment } = await import("./containmentDispatch");
    const oc = await dispatchContainment(args.tenantId, current.verb, current.target, {
      reason: `${current.actionReason ?? "containment"} — protected asset, approved by ${args.userId}`,
      requestedBy: args.userId,
      hostHint: found[0].host_hint ?? undefined,
      protectedOverride: { approvedBy: args.userId, heldActionId: current.id },
    });
    outcome = { effected: oc.effected, via: oc.via, detail: oc.detail };
  } catch (e: any) {
    outcome = { effected: false, via: "none", detail: `the action failed to start: ${e?.message ?? e}` };
  }
  const done = rowsOf(await db.execute(sql`
    UPDATE soar_held_actions SET outcome = ${JSON.stringify(outcome)}::jsonb WHERE tenant_id = ${args.tenantId} AND id = ${args.id} RETURNING *`));
  log.warn(`held ${current.verb} on protected '${current.target}' approved by ${args.userId}: ${outcome.effected ? "ran" : "did not take effect"} (${outcome.detail})`);
  return { ok: true, action: heldOf(done[0] ?? claimed[0]) };
}
