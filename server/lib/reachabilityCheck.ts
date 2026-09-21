/**
 * Does anything outside this machine actually reach ExSIEM?
 *
 * Everything else in this area answers "what address SHOULD an endpoint dial?"
 * (server/lib/installerBaseUrl.ts) and answers it well. Nothing answered
 * "and does that work?", so the first evidence an operator got was an agent
 * that never appeared on the Agents page — days later, with no way to tell a
 * wrong address from a closed port from a firewall from an agent that was
 * never actually started.
 *
 * WHAT THIS CAN AND CANNOT PROVE, kept separate on purpose, because a
 * reachability check that overstates itself is worse than none: it converts
 * "I don't know" into "someone told me it was fine".
 *
 *   • BOUND — this host answers on its own routable address, not just on
 *     loopback. Proven here, by connecting to that address from this machine.
 *     It catches a server bound to 127.0.0.1, the wrong port, and a local
 *     firewall that blocks the host's own interface.
 *
 *   • REACHED — something on another machine actually got here. NOT provable
 *     from this process by any amount of probing; the only honest evidence is
 *     a request that already arrived, so that is what is reported: whether any
 *     agent has ever checked in, and when the most recent one did.
 *
 * The gap between them is a network this code cannot see: a switch, a security
 * group, a client firewall, a VLAN. That gap is stated rather than papered over.
 */

import { request as httpRequest } from "http";
import { request as httpsRequest } from "https";
import {
  resolveInstallerBaseUrl,
  InstallerBaseUrlError,
  ownRoutableAddresses,
  networkSegments,
  type OwnAddress,
  type ResolvedInstallerBaseUrl,
} from "./installerBaseUrl";

export type ReachabilityState = "ok" | "warn" | "fail" | "unknown";

export interface ReachabilityFinding {
  id: "address" | "bound" | "networks" | "agents";
  state: ReachabilityState;
  /** One line an operator can act on. */
  summary: string;
  /** What was actually done to produce that verdict. */
  evidence: string;
  /** What to do, when there is something to do. */
  remedy?: string;
}

export interface ReachabilityReport {
  address: string | null;
  addressSource: string | null;
  findings: ReachabilityFinding[];
  /** The worst finding, so a page can show one badge. */
  worst: ReachabilityState;
  checkedAt: string;
}

/** GET a URL and report only whether an ExSIEM server answered. */
function probe(url: string, timeoutMs = 3000): Promise<{ ok: boolean; status?: number; detail: string }> {
  return new Promise((resolve) => {
    let u: URL;
    try { u = new URL(url); } catch { return resolve({ ok: false, detail: "not a valid URL" }); }
    const fn = u.protocol === "https:" ? httpsRequest : httpRequest;
    const req = fn(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (u.protocol === "https:" ? 443 : 80),
        path: u.pathname + u.search,
        method: "GET",
        // This connects to OUR OWN certificate over an address that may not be
        // in its SAN list (a LAN IP rarely is). The question here is whether
        // the socket answers, not whether the certificate is right for the
        // name — TLS validity is the TLS check's job, and failing this one on
        // it would report "unreachable" for a server that is reachable.
        rejectUnauthorized: false,
        timeout: timeoutMs,
      } as any,
      (res) => {
        // Drain: an undrained response keeps the socket alive.
        res.resume();
        resolve({ ok: (res.statusCode ?? 0) < 500, status: res.statusCode, detail: `HTTP ${res.statusCode}` });
      },
    );
    req.on("timeout", () => { req.destroy(); resolve({ ok: false, detail: "timed out" }); });
    req.on("error", (e: any) => resolve({ ok: false, detail: e?.code || e?.message || String(e) }));
    req.end();
  });
}

export interface AgentContactEvidence {
  /** Agents registered on this instance, across all tenants. */
  total: number;
  /** The most recent heartbeat from any of them, or null if none ever. */
  lastSeen: Date | null;
}

/**
 * Build the report.
 *
 * `agentEvidence` is passed in rather than queried here: this module must stay
 * importable by a test without dragging in the database, and the caller already
 * has storage in hand.
 */
export async function checkReachability(
  req: Parameters<typeof resolveInstallerBaseUrl>[0],
  agentEvidence: AgentContactEvidence,
  opts: {
    probe?: (url: string) => Promise<{ ok: boolean; status?: number; detail: string }>;
    /** Test seam only: this host's addresses. A split across two networks
     *  cannot be produced on a CI runner with one NIC, and a check that only
     *  runs on the machine that already has the fault is not a check. */
    own?: OwnAddress[];
  } = {},
): Promise<ReachabilityReport> {
  const findings: ReachabilityFinding[] = [];
  const run = opts.probe ?? probe;

  let resolved: ResolvedInstallerBaseUrl | null = null;
  try {
    resolved = await resolveInstallerBaseUrl(req);
  } catch (e: any) {
    if (!(e instanceof InstallerBaseUrlError)) throw e;
    findings.push({
      id: "address",
      state: "fail",
      summary: "This host has no address an endpoint could dial.",
      evidence: e.message,
      remedy: e.guidance[0],
    });
  }

  if (resolved) {
    findings.push({
      id: "address",
      state: resolved.reachable ? (resolved.secure ? "ok" : "warn") : "fail",
      summary: resolved.reachable
        ? `Endpoints are told to reach this instance at ${resolved.url}.`
        : `${resolved.url} means "this machine" to whatever dials it.`,
      evidence: resolved.note,
      remedy: resolved.guidance[0],
    });

    // The one thing a probe CAN settle: is the socket open on the address we
    // hand out, or only on loopback? Connecting to our own routable address
    // leaves this host's stack and comes back in through the real interface,
    // so a loopback-only bind and a local firewall both fail here.
    const health = await run(`${resolved.url}/api/health`);
    findings.push({
      id: "bound",
      state: health.ok ? "ok" : "fail",
      summary: health.ok
        ? `ExSIEM answers on ${resolved.url} — it is listening beyond loopback.`
        : `Nothing answered at ${resolved.url}/api/health, from this host.`,
      evidence: health.ok
        ? `GET ${resolved.url}/api/health → ${health.detail}. This proves the socket is open on that address; it does NOT prove another machine can route to it — a switch, a VLAN, a security group or a client-side firewall is not visible from here.`
        : `GET ${resolved.url}/api/health → ${health.detail}.`,
      remedy: health.ok
        ? undefined
        : "Check that ExSIEM is bound to 0.0.0.0 (HOST in .env), that the port is right, and that this host's own firewall allows it — e.g. `sudo ufw allow 5000/tcp`.",
    });
  }

  // A SPLIT THIS HOST CAN SEE AND AN OPERATOR USUALLY CANNOT.
  //
  // Only one address can be advertised. If this machine sits on two networks,
  // everything on the other one is handed an address it cannot route to, and
  // the failure is silent at every layer an operator would think to check: the
  // service is up, the port is open, the local probe above passes, and the
  // endpoint just never appears. Reported from a live install exactly this way
  // — a wired LAN address and a Wi-Fi address behind a second NAT router, no
  // route between them, and hours spent looking at ExSIEM.
  //
  // This is a WARNING and never a failure. Two networks is a perfectly ordinary
  // deployment; whether they route to each other is a fact about routers this
  // host cannot see. Naming the split is the whole contribution.
  const segments = networkSegments(opts.own ?? ownRoutableAddresses());
  if (segments.size > 1) {
    const advertised = resolved ? new URL(resolved.url).hostname : null;
    const lines = [...segments.entries()].map(([net, addrs]) => {
      const carries = advertised && addrs.some((a) => a.address === advertised);
      return `${net} — ${addrs.map((a) => `${a.address} (${a.iface})`).join(", ")}${carries ? "  ← the address endpoints are given" : ""}`;
    });
    findings.push({
      id: "networks",
      state: "warn",
      summary: `This host is on ${segments.size} networks, and endpoints can only be given an address on one of them.`,
      evidence: `${lines.join("\n")}\n\nAnything that can reach only one of these networks cannot reach ExSIEM unless the two route to each other — which this host has no way to check.`,
      remedy: advertised
        ? `If your endpoints are not on the network carrying ${advertised}, set PUBLIC_BASE_URL in .env to an address they can reach, or take the unused interface down.`
        : "Set PUBLIC_BASE_URL in .env to the address your endpoints can reach.",
    });
  }

  // The only evidence that anything OUTSIDE got here.
  const { total, lastSeen } = agentEvidence;
  if (total === 0) {
    findings.push({
      id: "agents",
      state: "unknown",
      summary: "No endpoint has ever checked in, so nothing has proven this instance is reachable.",
      evidence: "No agents are registered on this instance.",
      remedy: "Install an agent from the Agents page. Its installer preflights the connection and says what failed, if anything does.",
    });
  } else if (!lastSeen) {
    findings.push({
      id: "agents",
      state: "fail",
      summary: `${total} agent${total === 1 ? " is" : "s are"} registered, but none has ever checked in.`,
      evidence: "Every registered agent has a null last-heartbeat.",
      remedy: "The endpoints cannot reach this address, or the agents are not running. Run the installer's --status on one of them.",
    });
  } else {
    const ageMs = Date.now() - lastSeen.getTime();
    const hours = Math.floor(ageMs / 3_600_000);
    const fresh = ageMs < 15 * 60_000;
    findings.push({
      id: "agents",
      state: fresh ? "ok" : "warn",
      summary: fresh
        ? `Endpoints are reaching this instance — the most recent check-in was ${Math.max(0, Math.floor(ageMs / 60_000))} minute(s) ago.`
        : `No endpoint has checked in for ${hours >= 1 ? `${hours} hour(s)` : "over 15 minutes"}.`,
      evidence: `${total} agent${total === 1 ? "" : "s"} registered; most recent heartbeat ${lastSeen.toISOString()}. This is the only proof in this report that came from OFF this machine.`,
      remedy: fresh ? undefined : "If that is unexpected, the address agents were given may have stopped resolving — check one endpoint's agent-config.json.",
    });
  }

  const order: ReachabilityState[] = ["fail", "warn", "unknown", "ok"];
  const worst = order.find((s) => findings.some((f) => f.state === s)) ?? "ok";

  return {
    address: resolved?.url ?? null,
    addressSource: resolved?.source ?? null,
    findings,
    worst,
    checkedAt: new Date().toISOString(),
  };
}
