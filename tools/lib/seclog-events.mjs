/**
 * seclog-events — the synthetic enterprise behind ./generate_seclogs and the
 * Log Simulator page.
 *
 * One source for both, so the command line and the GUI send the same events.
 * The organisation itself — its products, their log formats, the background
 * traffic and the attack campaigns — is seclog-estate.mjs; the clock, the
 * seeded RNG and the indicator pool are seclog-core.mjs. This module puts
 * them behind the names both callers import, and owns how a line travels:
 * its framing (envelope) and the per-device source address it leaves from.
 *
 * Every timestamp comes from now(), which setClock() can move: the Log
 * Simulator's "past days" mode walks the clock back through a window instead
 * of waiting for it. Every generated line carries its own syslog header with
 * that time and its device's name; envelope() frames any line that does not.
 *
 * Module state (the RNG, the clock, the indicator pool) is shared, so one run
 * at a time per process — the CLI is its own process, and the server runs one
 * simulation at a time.
 */
import { rnd, pick, spread } from "./seclog-core.mjs";
import { ESTATE, ESTATE_FAMILIES, ESTATE_CAMPAIGNS } from "./seclog-estate.mjs";

export { setClock, now, seedRng, rnd, ri, pick, chance, IOC_POOL, buildIocPool } from "./seclog-core.mjs";

/** Device names by group: network, endpoint, windows, linux, identity, email, cloud, infra. */
export const HOSTS = ESTATE.reduce((acc, d) => ((acc[d.group] ??= []).push(d.name), acc), {});
export const ALL_HOSTS = ESTATE.map((d) => d.name);

// Weighted background mix — roughly what a mid-size company's SIEM sees.
// key/label/description are what the Log Simulator page lists.
export const FAMILIES = ESTATE_FAMILIES;
export const FAMILY_KEYS = FAMILIES.map((f) => f.key);

/**
 * One background event. `families` narrows the mix to those keys (by their
 * usual weights); omitted or empty, every family takes part.
 */
export function backgroundEvent(useIoc, families) {
  const pool = families && families.length ? FAMILIES.filter((f) => families.includes(f.key)) : FAMILIES;
  const mix = pool.length ? pool : FAMILIES;
  let r = rnd() * mix.reduce((a, f) => a + f.weight, 0);
  for (const f of mix) {
    if ((r -= f.weight) <= 0) return f.fn(useIoc);
  }
  return mix[0].fn(useIoc);
}

// ── Attack campaigns ──────────────────────────────────────────────────────────
// Multi-stage chains emitted as a coherent burst, so correlation and threshold
// rules have a real pattern to match and the playbooks those rules trigger run.
// Each campaign's lines are a second apart and end now (seclog-core spread).
export const CAMPAIGNS = ESTATE_CAMPAIGNS.map(([key, fn]) => [key, () => spread(fn)]);

/** What the Log Simulator page lists for each campaign. */
export const CAMPAIGN_INFO = Object.fromEntries(ESTATE_CAMPAIGNS.map(([key, , label, description]) => [key, { label, description }]));

/**
 * Give a line a syslog header if it has none, so the receiver files it at the
 * event's time rather than its arrival time. A line that already starts with
 * <PRI> carries its own (RFC 3164) timestamp from now() and is left alone.
 * The host is the device a record names (a web server for an access line,
 * "cloudtrail" for a CloudTrail record), else `fallbackHost`.
 */
export function envelope(line, at, fallbackHost = "exsiem-sim") {
  if (line.startsWith("<")) return line;
  let host = fallbackHost;
  if (line.startsWith("{")) {
    try {
      const o = JSON.parse(line);
      if (typeof o.device === "string" && o.device) host = o.device;
      else if (o.eventSource) host = "cloudtrail";
    } catch { /* keep the fallback */ }
  } else if (/^\S+ - - \[/.test(line)) {
    host = pick(HOSTS.linux.filter((h) => h.startsWith("web-")));   // a web access line
  }
  return `<134>1 ${at.toISOString()} ${host} exsiem-sim - - - ${line}`;
}

// ── Devices as log sources ────────────────────────────────────────────────────
// Every hostname the generator writes is a device a real estate would have:
// a firewall, a domain controller, a web server. A SIEM tells its log sources
// apart by the address a line ARRIVES from — never by the hostname inside it,
// which the sender writes and can forge (server/sourceAutoDiscovery.ts) — so
// when every device's lines leave through one socket, ExSIEM sees one source.
// Each device therefore has an address of its own: when the generator runs on
// the SIEM's host it sends each device's lines from that address, and ExSIEM
// files each device as its own source with its own traffic.

/**
 * Every device the generator names, in a fixed order, with the product it is
 * ("Palo Alto Networks PA-3220 firewall (PAN-OS)") and its group. envelope()'s
 * fallback host ("exsiem-sim") is not one: every generator frames its own
 * line with its device's name, and a row registered for it would sit idle.
 */
export const DEVICES = ESTATE.map((d) => ({ name: d.name, kind: d.product, group: d.group }));

/**
 * The address block devices send from: 127.77.0.10 upwards. Linux delivers the
 * whole of 127.0.0.0/8 to the loopback interface, so a socket can bind any of
 * these with no configuration; other systems may only have 127.0.0.1, and the
 * senders then fall back to one shared address.
 */
export const DEVICE_ADDRESS_BLOCK = "127.77.0.0/24";

/** The address a device sends from, or null for a name that is not one of DEVICES. */
export function deviceAddress(name) {
  const i = DEVICES.findIndex((d) => d.name === name);
  return i < 0 ? null : `127.77.0.${10 + i}`;
}

/** The name a device's Log Sources row carries: "pa-edge-01 — Palo Alto Networks PA-3220 firewall (PAN-OS)". */
export function deviceSourceName(name) {
  const d = DEVICES.find((x) => x.name === name);
  return d ? `${d.name} — ${d.kind}` : name;
}

/**
 * The device a framed line came from: the hostname in its syslog header
 * (RFC 3164, as sysline writes it, or RFC 5424, as envelope writes it).
 */
export function deviceOf(line) {
  const m = /^<\d{1,3}>1 \S+ (\S+) /.exec(line) ?? /^<\d{1,3}>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (\S+) /.exec(line);
  return m ? m[1] : null;
}

/**
 * True for an IPv4 loopback target, where per-device addresses work. The
 * device block is IPv4, so an IPv6 target (::1) cannot use it; "localhost"
 * counts, and a sender should then aim at 127.0.0.1 rather than let it
 * resolve to ::1 (see loopbackTarget).
 */
export function isLoopbackTarget(host) {
  const h = String(host ?? "").trim().toLowerCase();
  return h === "localhost" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

/** The IPv4 address to send to for a loopback target: "localhost" may resolve to ::1, which an IPv4 device address cannot reach. */
export function loopbackTarget(host) {
  return String(host ?? "").trim().toLowerCase() === "localhost" ? "127.0.0.1" : host;
}
