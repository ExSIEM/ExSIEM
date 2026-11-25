/**
 * ExSIEM — what stops working if you contain this?
 *
 * The moment an analyst reaches for "disable the account" or "isolate the
 * host" is the moment they know least about it. Is svc-backup a person or the
 * thing every nightly job runs as? Is 10.4.2.20 a laptop or the database forty
 * services connect to? Guess wrong one way and the intruder keeps the account;
 * guess wrong the other way and the response is the outage. So containment
 * waits for someone who knows the estate, and that wait is the attacker's time.
 *
 * The logs already hold most of the answer. This reads the last N days for one
 * account or one host and says what depends on it:
 *
 *   AN ACCOUNT  which systems it appears on and how often; whether it works
 *               the hours a person does or round the clock; how many
 *               addresses it comes from; when it was last active.
 *   A HOST      who signs in to it; which services it provides (ports others
 *               connect to, and how many different clients each has); how many
 *               other machines it reaches out to.
 *
 * and turns that into a plain statement of what containing it would interrupt.
 *
 * ── WHAT IT CANNOT KNOW ────────────────────────────────────────────────
 * Only what was logged. A dependency that produced no log line in the window —
 * a monthly job, a system ExSIEM receives nothing from — is not here, so
 * "nothing depends on it" is never what this says; it says nothing was SEEN to.
 * It reads counts, not meaning: forty clients on port 5432 is a database
 * because of the port, not because anything was understood. And it does not
 * decide: it is what an analyst reads before they do.
 */
import { sql } from "drizzle-orm";
import { db } from "./db";

export const IMPACT_DEFAULT_DAYS = 30;
export const IMPACT_MAX_DAYS = 90;
/** Active in at least this many of the 24 hours of the day is not a person's working pattern. */
export const UNATTENDED_HOURS = 20;
/** …on at least this share of the days in the window. */
export const UNATTENDED_DAY_SHARE = 0.6;
/** This many distinct clients on one port makes it a shared service. */
export const SHARED_SERVICE_CLIENTS = 5;

const WELL_KNOWN: Record<number, string> = {
  22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 88: "Kerberos", 123: "NTP", 135: "RPC", 139: "NetBIOS", 389: "LDAP", 443: "HTTPS", 445: "SMB file sharing",
  636: "LDAPS", 1433: "SQL Server", 1521: "Oracle", 3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5672: "AMQP", 5985: "WinRM", 6379: "Redis",
  8080: "HTTP (8080)", 8443: "HTTPS (8443)", 9092: "Kafka", 9200: "Elasticsearch", 27017: "MongoDB",
};

export interface UserImpactInput {
  windowDays: number;
  systems: Array<{ system: string; events: number; lastSeen: string }>;
  events: number;
  activeDays: number;
  activeHours: number;       // distinct hours of the day, 0–24
  addresses: number;
  lastSeen: string | null;
}
export interface HostImpactInput {
  windowDays: number;
  users: Array<{ user: string; events: number; lastSeen: string }>;
  services: Array<{ port: number; clients: number; events: number }>;
  outboundPeers: number;
  events: number;
  lastSeen: string | null;
}
export interface ImpactSummary {
  target: string;
  kind: "user" | "host";
  windowDays: number;
  /** How much was seen to depend on it. `unknown` when the logs hold nothing about it. */
  impact: "high" | "medium" | "low" | "unknown";
  headline: string;
  findings: string[];
  caveat: string;
}

const CAVEAT = (days: number) =>
  `From the last ${days} days of logs only. A dependency that logged nothing in that time, or that ExSIEM receives no logs from, is not counted.`;
const plural = (n: number, one: string, many = one + "s") => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

export function summariseUserImpact(user: string, d: UserImpactInput): ImpactSummary {
  if (d.events === 0) {
    return { target: user, kind: "user", windowDays: d.windowDays, impact: "unknown",
      headline: `Nothing in the last ${d.windowDays} days of logs mentions "${user}".`,
      findings: ["That is an absence of evidence, not evidence that disabling it is safe: the name may be logged in another form, or by systems ExSIEM does not receive."],
      caveat: CAVEAT(d.windowDays) };
  }
  const unattended = d.activeHours >= UNATTENDED_HOURS && d.activeDays >= Math.max(3, Math.ceil(d.windowDays * UNATTENDED_DAY_SHARE));
  const findings: string[] = [];
  findings.push(`Seen on ${plural(d.systems.length, "system")}: ${d.systems.slice(0, 6).map((s) => `${s.system} (${s.events.toLocaleString("en-US")})`).join(", ")}${d.systems.length > 6 ? `, and ${d.systems.length - 6} more` : ""}.`);
  findings.push(unattended
    ? `Active in ${d.activeHours} of the 24 hours of the day on ${d.activeDays} of ${d.windowDays} days. That is not a person's pattern: something runs under this account unattended.`
    : `Active in ${d.activeHours} of the 24 hours of the day on ${d.activeDays} of ${d.windowDays} days — the pattern of a person at work, not of a scheduled job.`);
  findings.push(`It comes from ${plural(d.addresses, "address", "addresses")}${d.lastSeen ? ` and was last active ${d.lastSeen.slice(0, 16).replace("T", " ")} UTC` : ""}.`);
  const impact: ImpactSummary["impact"] = unattended ? "high" : d.systems.length >= 5 ? "medium" : "low";
  const headline = unattended
    ? `Disabling "${user}" is likely to stop automated work on ${plural(d.systems.length, "system")}.`
    : d.systems.length >= 5
      ? `Disabling "${user}" locks a person out of ${plural(d.systems.length, "system")}; nothing was seen running under it unattended.`
      : `Disabling "${user}" locks a person out of ${plural(d.systems.length, "system")}; little else was seen to depend on it.`;
  return { target: user, kind: "user", windowDays: d.windowDays, impact, headline, findings, caveat: CAVEAT(d.windowDays) };
}

export function summariseHostImpact(host: string, d: HostImpactInput): ImpactSummary {
  if (d.events === 0 && d.services.length === 0 && d.users.length === 0) {
    return { target: host, kind: "host", windowDays: d.windowDays, impact: "unknown",
      headline: `Nothing in the last ${d.windowDays} days of logs is from or about ${host}.`,
      findings: ["That is an absence of evidence, not evidence that isolating it is safe: it may be logged under another name or address."],
      caveat: CAVEAT(d.windowDays) };
  }
  const shared = d.services.filter((s) => s.clients >= SHARED_SERVICE_CLIENTS).sort((a, b) => b.clients - a.clients);
  const name = (p: number) => WELL_KNOWN[p] ? `${WELL_KNOWN[p]} (port ${p})` : `port ${p}`;
  const findings: string[] = [];
  if (d.services.length) {
    findings.push(`Other machines connect to it on ${plural(d.services.length, "port")}: ${d.services.slice(0, 6).map((s) => `${name(s.port)} — ${plural(s.clients, "client")}`).join("; ")}${d.services.length > 6 ? `; and ${d.services.length - 6} more` : ""}.`);
  } else {
    findings.push("No machine was seen connecting to it: nothing in the logs shows it providing a service.");
  }
  findings.push(d.users.length
    ? `${plural(d.users.length, "account")} appear in its logs: ${d.users.slice(0, 6).map((u) => u.user).join(", ")}${d.users.length > 6 ? `, and ${d.users.length - 6} more` : ""}.`
    : "No account appears in its logs.");
  findings.push(`It reaches out to ${plural(d.outboundPeers, "other machine")}${d.lastSeen ? ` and last logged ${d.lastSeen.slice(0, 16).replace("T", " ")} UTC` : ""}.`);
  const clients = shared.reduce((n, s) => Math.max(n, s.clients), 0);
  const impact: ImpactSummary["impact"] = shared.length ? "high" : d.services.length || d.users.length >= 5 ? "medium" : "low";
  const headline = shared.length
    ? `Isolating ${host} cuts off ${name(shared[0].port)} for ${plural(clients, "client")}${shared.length > 1 ? ` and ${plural(shared.length - 1, "other shared service")}` : ""}.`
    : d.services.length
      ? `Isolating ${host} cuts off ${plural(d.services.length, "port")} that a few machines use; no widely shared service was seen on it.`
      : `Isolating ${host} interrupts ${plural(d.users.length, "account")} using it; it was not seen providing a service to other machines.`;
  return { target: host, kind: "host", windowDays: d.windowDays, impact, headline, findings, caveat: CAVEAT(d.windowDays) };
}

const clampDays = (d: number) => Math.max(1, Math.min(Math.floor(d) || IMPACT_DEFAULT_DAYS, IMPACT_MAX_DAYS));
const rowsOf = (r: unknown) => (((r as any)?.rows ?? []) as any[]);
const iso = (v: unknown) => (v ? new Date(v as any).toISOString() : null);

/** What the logs show depending on an account. */
export async function userImpact(tenantId: string, user: string, days: number): Promise<ImpactSummary> {
  const windowDays = clampDays(days);
  const since = new Date(Date.now() - windowDays * 86_400_000);
  const u = user.trim();
  const systems = rowsOf(await db.execute(sql`
    SELECT source AS system, count(*)::int AS events, max(timestamp) AS last
      FROM security_logs
     WHERE tenant_id = ${tenantId} AND timestamp >= ${since} AND lower("user") = lower(${u})
     GROUP BY source ORDER BY count(*) DESC LIMIT 50`));
  const tot = rowsOf(await db.execute(sql`
    SELECT count(*)::int AS events,
           count(DISTINCT date_trunc('day', timestamp))::int AS days,
           count(DISTINCT extract(hour FROM timestamp))::int AS hours,
           count(DISTINCT source_ip)::int AS addresses,
           max(timestamp) AS last
      FROM security_logs
     WHERE tenant_id = ${tenantId} AND timestamp >= ${since} AND lower("user") = lower(${u})`))[0] ?? {};
  return summariseUserImpact(u, {
    windowDays,
    systems: systems.map((s) => ({ system: String(s.system), events: Number(s.events), lastSeen: iso(s.last) ?? "" })),
    events: Number(tot.events) || 0, activeDays: Number(tot.days) || 0, activeHours: Number(tot.hours) || 0,
    addresses: Number(tot.addresses) || 0, lastSeen: iso(tot.last),
  });
}

/**
 * What the logs show depending on a host. `host` is the name it logs under;
 * `ip` its address. Either may be given; who connects to it can only be read
 * from the address.
 */
export async function hostImpact(tenantId: string, target: { host?: string; ip?: string }, days: number): Promise<ImpactSummary> {
  const windowDays = clampDays(days);
  const since = new Date(Date.now() - windowDays * 86_400_000);
  const host = target.host?.trim() || null;
  const ip = target.ip?.trim() || null;
  const users = host ? rowsOf(await db.execute(sql`
    SELECT "user" AS u, count(*)::int AS events, max(timestamp) AS last
      FROM security_logs
     WHERE tenant_id = ${tenantId} AND timestamp >= ${since} AND source = ${host} AND "user" IS NOT NULL AND "user" <> ''
     GROUP BY "user" ORDER BY count(*) DESC LIMIT 50`)) : [];
  const services = ip ? rowsOf(await db.execute(sql`
    SELECT port, count(DISTINCT source_ip)::int AS clients, count(*)::int AS events
      FROM security_logs
     WHERE tenant_id = ${tenantId} AND timestamp >= ${since} AND destination_ip = ${ip} AND port IS NOT NULL AND source_ip IS NOT NULL AND source_ip <> ${ip}
     GROUP BY port ORDER BY count(DISTINCT source_ip) DESC, count(*) DESC LIMIT 30`)) : [];
  const out = ip ? rowsOf(await db.execute(sql`
    SELECT count(DISTINCT destination_ip)::int AS peers
      FROM security_logs
     WHERE tenant_id = ${tenantId} AND timestamp >= ${since} AND source_ip = ${ip} AND destination_ip IS NOT NULL AND destination_ip <> ${ip}`))[0] ?? {} : {};
  const tot = rowsOf(await db.execute(sql`
    SELECT count(*)::int AS events, max(timestamp) AS last
      FROM security_logs
     WHERE tenant_id = ${tenantId} AND timestamp >= ${since}
       AND (${host ? sql`source = ${host}` : sql`false`} OR ${ip ? sql`source_ip = ${ip} OR destination_ip = ${ip}` : sql`false`})`))[0] ?? {};
  return summariseHostImpact(host && ip ? `${host} (${ip})` : (host ?? ip ?? "unknown"), {
    windowDays,
    users: users.map((x) => ({ user: String(x.u), events: Number(x.events), lastSeen: iso(x.last) ?? "" })),
    services: services.map((s) => ({ port: Number(s.port), clients: Number(s.clients), events: Number(s.events) })),
    outboundPeers: Number((out as any).peers) || 0, events: Number(tot.events) || 0, lastSeen: iso(tot.last),
  });
}
