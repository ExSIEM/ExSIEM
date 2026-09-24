/**
 * The address an installer bakes in — the one every agent dials forever after.
 *
 * WHAT WENT WRONG. Three routes computed it inline, identically:
 *
 *   const baseUrl = (process.env.PUBLIC_BASE_URL
 *     || `${fwdProto || req.protocol}://${fwdHost || req.get("host")}`)
 *
 * PUBLIC_BASE_URL is unset on every default install (install.sh never writes
 * it), so the fallback decided it: the Host header of the browser that clicked
 * Download. An administrator working on the ExSIEM box — the ordinary first-run
 * case — is browsing http://127.0.0.1:5000, so that string was written into the
 * agent's config, shipped to a laptop across the building, and dialled there,
 * where 127.0.0.1 is the laptop. The Windows .exe preflights before it touches
 * the machine, so it refused to install at all; the .ps1, .sh, .deb and .msi
 * installed happily and reported nothing, which is the worse half.
 *
 * This is the same defect as B54-UX-006 (the mobile QR code encoding the
 * administrator's own loopback origin), and it survived that fix because the
 * classifier written to prevent it lived in `client/src` where the server could
 * not reach it. It is now in `shared/deploymentOrigin.ts` and this module is
 * the server's caller.
 *
 * THE RULE. An address chosen automatically must be one another machine can
 * dial. The Host header is used only when it already is one; otherwise this
 * module answers the question the operator actually meant — "what do OTHER
 * devices reach this host at?" — from the host itself:
 *
 *   1. an explicit override the operator typed (they know their network)
 *   2. PUBLIC_BASE_URL, the durable answer
 *   3. the request's own host, when it is not loopback (a reverse proxy, or an
 *      administrator already browsing by IP or name)
 *   4. this host's routable LAN address — an address needs no resolver, so it
 *      is the one thing this host can offer that does not depend on what some
 *      other machine's DNS happens to know. On a host with more than one NIC,
 *      the routing table picks which (see defaultRouteAddress); it used to be
 *      alphabetical order on the interface name.
 *   5. this host's DNS name, when a real DNS server serves it — offered, and
 *      pickable, but not chosen automatically (see resolvableHostNames)
 *
 * Loopback never appears in 3–5. It CAN be reached through 1 — an agent on the
 * SIEM host itself is a real deployment — but only because someone typed it.
 */

import type { Request } from "express";
import { networkInterfaces, hostname } from "os";
import { promises as dnsPromises } from "dns";
import { createSocket } from "dgram";
import { classifyHost, type OriginClass } from "@shared/deploymentOrigin";

export type BaseUrlSource = "override" | "PUBLIC_BASE_URL" | "request" | "dns-name" | "interface";

export interface InstallerAddressCandidate {
  /** Absolute base URL, no trailing slash. */
  url: string;
  kind: "dns-name" | "interface";
  /** Where it came from, in the operator's terms. */
  detail: string;
}

export interface ResolvedInstallerBaseUrl {
  /** Absolute base URL, no trailing slash — what gets baked in. */
  url: string;
  source: BaseUrlSource;
  originClass: OriginClass;
  /** Another machine can route to this host. Always true unless overridden. */
  reachable: boolean;
  /** https — agents verify certificates only against this. */
  secure: boolean;
  /** One sentence naming where the address came from. */
  note: string;
  /** Every address this host answers to, best first, for an operator picker. */
  candidates: InstallerAddressCandidate[];
  /** Worth saying even when the address is fine (e.g. plain HTTP, LAN-only). */
  guidance: string[];
}

/** No usable address could be determined, and none was supplied. */
export class InstallerBaseUrlError extends Error {
  constructor(
    message: string,
    readonly candidates: InstallerAddressCandidate[],
    readonly guidance: string[],
  ) {
    super(message);
    this.name = "InstallerBaseUrlError";
  }
}

/** Strip a trailing slash and any whitespace. */
function tidy(url: string): string {
  return String(url || "").trim().replace(/\/+$/, "");
}

/**
 * Parse to an absolute http(s) origin, or null.
 *
 * Deliberately narrower than `new URL()`: a path, query or fragment is dropped
 * rather than carried, because everything downstream concatenates
 * `${base}/api/...` and a base with a path would produce a URL nobody wrote.
 */
export function toBaseUrl(raw: string | null | undefined): string | null {
  const value = tidy(raw ?? "");
  if (!value) return null;
  let u: URL;
  try { u = new URL(value); } catch { return null; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  // Bracketed IPv6 survives `new URL().origin`, but the installer generators'
  // own sanitizer rejects brackets — so refuse it here, where the message can
  // still say something useful, rather than throwing "Unsafe base URL" later.
  if (u.hostname.includes(":")) return null;
  return u.origin;
}

// Interfaces that exist on a host without being how anything reaches it: the
// container and VM bridges, the tunnels, the overlays. They are not excluded
// (a Tailscale address may be exactly how a remote endpoint gets here) — they
// are ranked below a physical NIC, so a laptop with Docker installed does not
// hand out 172.17.0.1.
const VIRTUAL_IFACE = /^(docker|br-|veth|virbr|vmnet|vboxnet|tun|tap|utun|wg|zt|tailscale|nebula|lxcbr|cni|flannel|kube|Hyper-V|vEthernet|Loopback Pseudo)/i;

export interface OwnAddress {
  address: string;
  iface: string;
  originClass: OriginClass;
  rank: number;
  /** Dotted-quad netmask, when the platform reported one. Used to tell two
   *  addresses on the SAME network from two addresses on networks that cannot
   *  see each other — see networkSegments. */
  netmask?: string;
  /** This is the address the kernel leaves the network from. See rankOwnAddressesByRoute. */
  viaDefaultRoute?: boolean;
}

/**
 * Every IPv4 address this host holds that another machine could dial, best
 * first.
 *
 * IPv4 only, and that is a decision rather than an omission: the generated
 * installers embed the URL in shell, PowerShell and JSON string literals whose
 * sanitizer rejects the brackets an IPv6 authority requires. An IPv6-only
 * deployment sets PUBLIC_BASE_URL, which is not parsed by that path.
 */
export function ownRoutableAddresses(): OwnAddress[] {
  const out: OwnAddress[] = [];
  const ifaces = networkInterfaces();
  for (const [iface, addrs] of Object.entries(ifaces)) {
    for (const a of addrs || []) {
      // Node <18 reports family as a string, >=18 as a number. Accept both.
      const isV4 = a.family === "IPv4" || (a.family as unknown as number) === 4;
      if (!isV4 || a.internal) continue;
      const originClass = classifyHost(a.address);
      if (originClass !== "private-lan" && originClass !== "public") continue;
      // A link-local 169.254.x address means DHCP failed. It classifies as
      // private-lan and is technically on-link, but baking it into a fleet's
      // config pins them to an address this host loses the moment DHCP works.
      const linkLocal = a.address.startsWith("169.254.");
      const rank = linkLocal ? 3 : VIRTUAL_IFACE.test(iface) ? 2 : originClass === "public" ? 0 : 1;
      out.push({ address: a.address, iface, originClass, rank, netmask: a.netmask || undefined });
    }
  }
  return out.sort((x, y) => x.rank - y.rank || x.iface.localeCompare(y.iface) || x.address.localeCompare(y.address));
}

/**
 * The source address the kernel would use to leave this network — the address
 * on the default-route interface.
 *
 * WHY THIS EXISTS. The ranking above breaks ties with
 * `iface.localeCompare(...)`, which is alphabetical order dressed up as a
 * decision. On a host with one NIC it never matters. On a host with two it
 * decides which network the entire fleet is told to dial, and it decides it by
 * SPELLING: `enp3s0` beats `wlp3s0` because "e" sorts before "w".
 *
 * That is not hypothetical. Reported from a live install: one machine holding
 * 192.168.1.133 (wired, the LAN the agents are on) and 192.168.12.191 (Wi-Fi,
 * behind a second NAT router with no route back to the first). Half the fleet
 * is unreachable whichever one is advertised, and alphabetical order picked the
 * right one by luck. Nothing in the code made it right.
 *
 * The kernel already knows the answer and asking costs nothing: `connect()` on
 * a UDP socket sends no packet — it only asks the routing table to select a
 * source address for that destination — and the socket then reports it. The
 * destinations below are never contacted, and no DNS is involved (both are
 * literals).
 *
 * THE HONEST LIMIT. "The address this host reaches the internet from" is not
 * the same question as "the address an agent reaches this host at", and on a
 * box whose default route is a VPN or a cellular dongle while the fleet sits on
 * a LAN, they differ. This is a better guess, not proof — it comes from the
 * routing table instead of a string comparison. Every other address is still
 * offered, and an operator who knows their network still overrides it.
 *
 * Returns null when there is no default route at all, in which case the
 * ordering is exactly what it was before.
 */
export function defaultRouteAddress(timeoutMs = 400): Promise<string | null> {
  // Two destinations, so a route that blackholes one specific address still
  // answers. Nothing is ever sent to either.
  const probes = ["1.1.1.1", "8.8.8.8"];
  return new Promise<string | null>((resolve) => {
    let settled = false;
    let pending = probes.length;
    const finish = (v: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(v);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    timer.unref?.();

    const oneFailed = () => { if (--pending <= 0) finish(null); };

    for (const dest of probes) {
      let sock: ReturnType<typeof createSocket>;
      try { sock = createSocket("udp4"); } catch { oneFailed(); continue; }
      const close = () => { try { sock.close(); } catch { /* already closed */ } };
      sock.on("error", () => { close(); oneFailed(); });
      try {
        sock.connect(53, dest, () => {
          let addr: string | null;
          try { addr = sock.address().address || null; } catch { addr = null; }
          close();
          // 0.0.0.0 means the kernel declined to commit to a source address.
          if (addr && addr !== "0.0.0.0") finish(addr);
          else oneFailed();
        });
      } catch { close(); oneFailed(); }
    }
    if (probes.length === 0) finish(null);
  });
}

/**
 * Put the default-route address first, and mark it so the operator sees why.
 *
 * Pure on purpose. The promotion is the part that can regress, and a gate that
 * needs a second NIC to run is a gate that never runs — so the routing probe is
 * separated from the decision it feeds.
 *
 * A link-local (169.254.x) address is never promoted, even when it IS the route
 * the kernel picks: DHCP having failed does not make it a good thing to bake
 * into a fleet's configuration.
 */
export function rankOwnAddressesByRoute(own: OwnAddress[], routeAddress: string | null): OwnAddress[] {
  if (!routeAddress) return own;
  const hit = own.find((a) => a.address === routeAddress);
  if (!hit) return own;                 // the route leaves via an address we do not offer
  if (hit.rank === 3) return own;       // link-local: routable today, gone when DHCP recovers
  return [{ ...hit, viaDefaultRoute: true }, ...own.filter((a) => a !== hit)];
}

/**
 * Group this host's addresses by the network each one is on.
 *
 * A machine with an address on two networks can only ever advertise ONE of
 * them, and an agent on the other side of the split sees nothing at all — not a
 * refused connection, not a TLS error, just silence. That is precisely the shape
 * that cost a live install an afternoon: the SIEM held 192.168.1.133 on the LAN
 * and 192.168.12.191 on a hotspot behind its own NAT, with no route between
 * them, and every symptom pointed at ExSIEM rather than at the network.
 *
 * This host cannot know whether the two networks route to one another — that is
 * a fact about routers it cannot see. What it CAN do is notice the split and
 * say so, which is the difference between an operator checking their routing in
 * a minute and an operator reinstalling the agent for the fourth time.
 *
 * An address whose netmask the platform did not report is placed in its own
 * segment keyed by the address itself, so it is never silently merged into
 * another.
 */
export function networkSegments(own: OwnAddress[]): Map<string, OwnAddress[]> {
  const octets = (s: string) => s.split(".").map((n) => Number(n));
  const segments = new Map<string, OwnAddress[]>();
  for (const a of own) {
    let key = `unknown:${a.address}`;
    const ip = octets(a.address);
    const mask = a.netmask ? octets(a.netmask) : null;
    if (mask && ip.length === 4 && mask.length === 4 && ip.every(Number.isFinite) && mask.every(Number.isFinite)) {
      const net = ip.map((v, i) => v & mask[i]).join(".");
      const bits = mask.reduce((acc, v) => acc + ((v >>> 0).toString(2).match(/1/g)?.length ?? 0), 0);
      key = `${net}/${bits}`;
    }
    const bucket = segments.get(key);
    if (bucket) bucket.push(a);
    else segments.set(key, [a]);
  }
  return segments;
}

/** Give up on a resolver rather than hang a download behind it. */
function withTimeout<T>(p: Promise<T>, ms: number): Promise<T | null> {
  return Promise.race([
    p.catch(() => null),
    new Promise<null>((resolve) => setTimeout(() => resolve(null), ms).unref?.()),
  ]);
}

/**
 * A DNS name for this host that a real DNS server serves.
 *
 * THIS WAS WRONG, AND WRONG IN THE WAY THIS WHOLE MODULE EXISTS TO PREVENT.
 * It confirmed names with `dns.lookup()`, which is getaddrinfo: /etc/hosts,
 * mDNS, LLMNR, the nsswitch stack. All of that is local. A name only THIS
 * machine can resolve passed the check and was then handed to the fleet as the
 * address to dial. Reported from a live install: the boot banner advertised
 * `http://jstump-ubuntu.lan:5000`, which nothing else on the network could
 * reach — the same "proved it here, assumed it holds there" error as the
 * loopback address it replaced, one layer further in.
 *
 * `dns.resolve4` asks the configured DNS servers instead, so a name that lives
 * only in /etc/hosts or mDNS is now rejected. An endpoint on the same network
 * usually uses the same resolvers, which makes this a far better proxy for
 * "they can resolve it too" — but it is still a proxy, not proof, and this host
 * cannot obtain proof. That is exactly why a name is no longer CHOSEN
 * automatically: see installerAddressCandidates, which ranks addresses first.
 *
 * Both directions are tried: the configured hostname, and the PTR record of
 * each routable address (which is how a DHCP-registered host usually gets a
 * name it did not configure itself).
 */
export async function resolvableHostNames(own: OwnAddress[], timeoutMs = 1500): Promise<string[]> {
  const ours = new Set(own.map((a) => a.address));
  if (ours.size === 0) return [];

  const seen = new Set<string>();
  const names: string[] = [];
  const consider = (raw: string | null | undefined) => {
    const n = String(raw || "").trim().replace(/\.$/, "").toLowerCase();
    if (!n || seen.has(n)) return;
    // A single-label name resolves only through a local suffix search that the
    // endpoint may not share; a loopback alias resolves to the endpoint itself.
    if (classifyHost(n) === "loopback") return;
    seen.add(n);
    names.push(n);
  };

  consider(hostname());
  const ptrs = await withTimeout(
    Promise.all(own.slice(0, 4).map((a) => dnsPromises.reverse(a.address).catch(() => [] as string[]))),
    timeoutMs,
  );
  for (const list of ptrs || []) for (const n of list) consider(n);

  const confirmed: string[] = [];
  for (const name of names) {
    // resolve4, NOT lookup: lookup would accept a name that exists only in this
    // machine's /etc/hosts or over mDNS, which no endpoint can use.
    const looked = await withTimeout(dnsPromises.resolve4(name), timeoutMs);
    if (!looked) continue;
    if (looked.some((addr) => ours.has(addr))) confirmed.push(name);
  }
  // A fully-qualified name beats a bare label: it resolves from anywhere the
  // domain does, rather than only where the search suffix matches.
  return confirmed.sort((a, b) => Number(b.includes(".")) - Number(a.includes(".")) || a.localeCompare(b));
}

let cache: { at: number; key: string; candidates: InstallerAddressCandidate[] } | null = null;
const CACHE_MS = 60_000;

/**
 * The best address this host knows for itself, for callers with no request in
 * hand and no ability to await one.
 *
 * The schedulers are the reason it exists. A nightly report e-mail is composed
 * by a timer, not by a browser, so `publicUrlFor` had nothing to derive an
 * address from and returned a ROOT-RELATIVE path — which resolves to nothing in
 * a mail client, so every "Download report" button in every scheduled e-mail was
 * dead unless PUBLIC_BASE_URL happened to be set. This host's own address is a
 * better answer than no answer, and it is one the resolver already computes.
 *
 * Populated at boot (server/index.ts warms it) and refreshed by every
 * installerAddressCandidates call. Null until then, and null on a host with no
 * routable address — both of which mean "keep doing what you did before".
 */
let bestKnown: string | null = null;

/** The last routable address resolved for this host, or null if none is known. */
export function bestKnownPublicOrigin(): string | null {
  const configured = toBaseUrl(process.env.PUBLIC_BASE_URL);
  return configured ?? bestKnown;
}

/** Compute and remember this host's own address. Called once at boot. */
export async function refreshBestKnownPublicOrigin(proto: string, port: string): Promise<string | null> {
  await installerAddressCandidates(proto, port);
  return bestKnownPublicOrigin();
}

/**
 * The addresses this host can offer an agent, best first.
 *
 * Cached for a minute: the Agents page asks on every dialog open, and a DNS
 * round trip per keystroke-free page load is not worth the freshness on data
 * that changes when a NIC does.
 */
export async function installerAddressCandidates(proto: string, port: string): Promise<InstallerAddressCandidate[]> {
  const key = `${proto}|${port}`;
  if (cache && cache.key === key && Date.now() - cache.at < CACHE_MS) return cache.candidates;

  const own = rankOwnAddressesByRoute(ownRoutableAddresses(), await defaultRouteAddress());
  const authority = (host: string) => (port ? `${host}:${port}` : host);
  const candidates: InstallerAddressCandidate[] = [];

  // ADDRESSES FIRST, AND THE ORDER IS THE DECISION.
  //
  // candidates[0] is what gets chosen automatically, and it used to be the DNS
  // name — "it survives DHCP, and it is what an endpoint's resolver will use".
  // The first half is true. The second was an assumption this host is not in a
  // position to make, and it was wrong on a real network: the name resolved
  // here and nowhere else, so the banner advertised an address the fleet could
  // not reach.
  //
  // An IP address needs no resolver at all. On the network it is on, it either
  // routes or it does not, and nothing in between can silently differ between
  // this machine and an endpoint. That makes it the only candidate this host
  // can offer on its own authority, so it is the one chosen without asking.
  //
  // The name is still offered — it is genuinely the better address once DNS is
  // known to serve it fleet-wide, and the install dialog lets an operator pick
  // it in one click. What changed is that picking it is now THEIR call, made
  // with knowledge of their network, rather than this host's guess about it.
  for (const a of own) {
    candidates.push({
      url: `${proto}://${authority(a.address)}`,
      kind: "interface",
      detail: `${a.originClass === "public" ? "Public" : "LAN"} address on interface ${a.iface}${a.viaDefaultRoute ? ", which is how this host reaches the rest of the network" : ""} — needs no DNS`,
    });
  }
  for (const name of await resolvableHostNames(own)) {
    candidates.push({
      url: `${proto}://${authority(name)}`,
      kind: "dns-name",
      detail: `DNS name of this host — better than an address IF your endpoints' DNS serves it, which this host cannot verify`,
    });
  }

  cache = { at: Date.now(), key, candidates };
  if (candidates.length > 0) bestKnown = candidates[0].url;
  return candidates;
}

/** Only for tests: drop the memoized candidate list and the remembered address. */
export function _resetInstallerAddressCache(): void {
  cache = null;
  bestKnown = null;
}

/** The port an agent should dial: the one this request came in on, else PORT. */
function requestPort(req: Pick<Request, "get" | "protocol" | "headers">): string {
  const fwdPort = String((req.headers?.["x-forwarded-port"] as string) || "").split(",")[0].trim();
  if (/^\d{1,5}$/.test(fwdPort)) return fwdPort;

  // The Host header is AUTHORITATIVE for the public authority, including the
  // absence of a port.
  //
  // WHAT WENT WRONG. When the host carried no port this fell through to
  // `process.env.PORT` — which is where the APP LISTENS, not where the world
  // reaches it. Those are the same number only on a direct plain-HTTP install.
  // On every reverse-proxy deployment, which is every TLS install this
  // project ships, they differ, and the difference is the whole address.
  //
  // Observed on a fresh standalone install, in the Reachability panel:
  //
  //   Endpoints are told to reach this instance at https://192.168.1.133:5000.
  //   Nothing answered at https://192.168.1.133:5000/api/health → ECONNREFUSED.
  //
  // nginx was serving 443 and the app was bound to 127.0.0.1:5000 — which is
  // what a standalone install is SUPPOSED to do. So the port the fleet was
  // being handed was one nothing listens on, on the one deployment shape the
  // installer recommends. Every agent would have been refused, and the
  // installer's own summary printed the right address (no port) one screen
  // earlier, so the two disagreed with nobody to notice.
  //
  // A Host of "siem.example.com" means port 443 under https and 80 under http.
  // That is how URLs work, and emitting nothing is how you say it. PORT is a
  // fallback only when there is NO request to read — the scheduler path, which
  // passes its port explicitly anyway.
  const host = String(req.get?.("host") || "");
  if (host) {
    const m = host.match(/:(\d{1,5})$/);
    return m ? m[1] : "";   // no port in the authority = the scheme's default
  }

  const envPort = String(process.env.PORT || "").trim();
  if (/^\d{1,5}$/.test(envPort)) return envPort;
  return "5000";
}

/** The scheme an agent should dial, honouring a terminating reverse proxy. */
function requestProto(req: Pick<Request, "get" | "protocol" | "headers">): string {
  const fwd = String((req.headers?.["x-forwarded-proto"] as string) || "").split(",")[0].trim().toLowerCase();
  return fwd === "https" || fwd === "http" ? fwd : (req.protocol === "https" ? "https" : "http");
}

/** The origin this request arrived through, exactly as the old inline code built it. */
function requestOrigin(req: Pick<Request, "get" | "protocol" | "headers">): string | null {
  const fwdHost = String((req.headers?.["x-forwarded-host"] as string) || "").split(",")[0].trim();
  const host = fwdHost || String(req.get?.("host") || "");
  if (!host) return null;
  return toBaseUrl(`${requestProto(req)}://${host}`);
}

function describe(url: string, source: BaseUrlSource, note: string, candidates: InstallerAddressCandidate[]): ResolvedInstallerBaseUrl {
  const originClass = classifyHost(new URL(url).hostname);
  const secure = url.toLowerCase().startsWith("https://");
  const reachable = originClass === "private-lan" || originClass === "public";
  const guidance: string[] = [];
  if (!reachable) {
    guidance.push(`${url} cannot be dialled from another machine — an agent that receives it will try to reach ITSELF. Use it only for an agent running on this host.`);
  }
  if (!secure && reachable) {
    guidance.push("This is a plain-HTTP address, so agents will not verify a TLS certificate. Put ExSIEM behind HTTPS and set PUBLIC_BASE_URL to that address before enrolling endpoints you care about.");
  }
  if (originClass === "private-lan") {
    guidance.push("This is a private address: only endpoints on this network can reach it. Endpoints elsewhere need a public hostname or a VPN.");
  }
  return { url, source, originClass, reachable, secure, note, candidates, guidance };
}

export interface ResolveOpts {
  /** An address the operator typed. Honoured verbatim, loopback included. */
  override?: string | null;
  /**
   * Where this host's own addresses come from. Defaults to the real interface
   * and DNS lookup; injected by the gate so "this host has no routable address"
   * can be exercised on a machine that has one.
   */
  discover?: (proto: string, port: string) => Promise<InstallerAddressCandidate[]>;
}

/**
 * Decide the address to bake into an installer.
 *
 * Throws `InstallerBaseUrlError` only when there is genuinely nothing to offer:
 * no override, no PUBLIC_BASE_URL, a loopback request, and a host with no
 * routable address of its own. That host cannot be reached by an agent no
 * matter what is written into the file, so producing one would be a lie.
 */
export async function resolveInstallerBaseUrl(
  req: Pick<Request, "get" | "protocol" | "headers">,
  opts: ResolveOpts = {},
): Promise<ResolvedInstallerBaseUrl> {
  const proto = requestProto(req);
  const port = requestPort(req);
  const candidates = await (opts.discover ?? installerAddressCandidates)(proto, port);

  // 1. What the operator typed. Loopback is allowed HERE and only here: an
  //    agent on the ExSIEM host itself is a real deployment, and the person
  //    entering the address is the one who knows which case this is.
  if (opts.override != null && String(opts.override).trim() !== "") {
    const url = toBaseUrl(opts.override);
    if (!url) {
      throw new InstallerBaseUrlError(
        `"${String(opts.override).trim().slice(0, 200)}" is not an http(s) address. Use a form like https://siem.example.com or http://192.168.1.10:5000.`,
        candidates,
        ["Include the scheme and, unless it is 80 or 443, the port."],
      );
    }
    return describe(url, "override", "The address you entered for this download.", candidates);
  }

  // 2. The durable answer. Trusted as typed, for the same reason as an
  //    override: an operator set it deliberately.
  const configured = toBaseUrl(process.env.PUBLIC_BASE_URL);
  if (configured) {
    return describe(configured, "PUBLIC_BASE_URL", "PUBLIC_BASE_URL, the address configured for this instance.", candidates);
  }

  // 3. The request's own host — but only when it is already an address another
  //    machine could dial. This is the branch that used to run unconditionally.
  const origin = requestOrigin(req);
  if (origin) {
    const cls = classifyHost(new URL(origin).hostname);
    if (cls === "private-lan" || cls === "public") {
      return describe(origin, "request", "The address you are reaching ExSIEM at in this browser.", candidates);
    }
  }

  // 4/5. The request came in over loopback. Ask the host what it answers to.
  const best = candidates[0];
  if (best) {
    return describe(
      best.url,
      best.kind === "dns-name" ? "dns-name" : "interface",
      origin
        ? `You are browsing ExSIEM at ${origin}, which an endpoint would resolve to itself — so this host's own ${best.kind === "dns-name" ? "DNS name" : "network address"} was used instead. Set PUBLIC_BASE_URL to make this permanent.`
        : `This host's own ${best.kind === "dns-name" ? "DNS name" : "network address"}. Set PUBLIC_BASE_URL to make this permanent.`,
      candidates,
    );
  }

  throw new InstallerBaseUrlError(
    origin
      ? `This ExSIEM host has no network address an agent could dial. You are browsing it at ${origin}, which resolves to the endpoint itself, and no routable interface was found on this machine.`
      : "This ExSIEM host has no network address an agent could dial, and the request carried no host to fall back to.",
    candidates,
    [
      "Set PUBLIC_BASE_URL to the address endpoints reach this instance at, e.g. PUBLIC_BASE_URL=https://siem.example.com, and restart ExSIEM.",
      "If this host really has only a loopback interface (a laptop with no network, a container on none), the agent must run on this same machine — pass the address explicitly to download an installer for it.",
    ],
  );
}
