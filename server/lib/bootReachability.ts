/**
 * What the boot banner may call reachable.
 *
 * WHAT WENT WRONG. Two lines, printed seconds apart by the same worker:
 *
 *   Server serving on port 5399, bound to 127.0.0.1 (loopback only, from HOST)
 *   Reachable from other machines at: http://192.0.2.2:5399
 *
 * The first is accurate. The second was printed unconditionally: the candidate
 * resolver deliberately discovers NON-loopback interfaces (that is its whole
 * job — "what do other devices reach this host at?"), and the banner then
 * pasted this host's LAN address onto the NODE listener's port without ever
 * asking what that listener is bound to. A TCP connect to the advertised
 * address is refused; only 127.0.0.1 answers (audit L-04).
 *
 * The address is not the wrong part. `install.sh` writes HOST=127.0.0.1 for a
 * standalone install precisely so nginx is the Node port's only client — so in
 * that topology the LAN address IS how the fleet gets in, on the PROXY's port,
 * over TLS. What this host cannot do is pair that address with its own direct
 * port and call the result reachable. It does not know the proxy's port; only
 * the operator does, and PUBLIC_BASE_URL is where they say it.
 *
 * THE RULE, and it is the same rule as everywhere else in this area: an address
 * this host hands out must be one something else can dial. A loopback bind can
 * make no such offer, so it makes none — it says what is true (the listener is
 * loopback-only), names the addresses the host answers to WITHOUT a port so an
 * operator can build the proxy URL, and asks for PUBLIC_BASE_URL.
 *
 * Pure, and separate from server/index.ts, so the decision can be tested
 * against every bind shape without booting a server.
 */

import { isLoopbackHost } from "./listenAddress";

export interface BootReachabilityInput {
  /** The address the API listener is bound to (`_apiHost.host`). */
  bindHost: string;
  /** The port that listener holds. */
  port: string;
  /** PUBLIC_BASE_URL, exactly as configured. */
  publicBaseUrl?: string;
  /** Direct endpoints the address resolver offers, best first, WITH the port. */
  candidates: readonly string[];
  /** Addresses this host answers to, WITHOUT a port — for the loopback advice. */
  ownAddresses?: readonly string[];
}

export interface BootReachability {
  /** Lines to log, in order. */
  lines: string[];
  /** Endpoints this banner presents as reachable from another machine. */
  advertised: string[];
  /**
   * Whether the boot path may memoize a direct `host:port` origin as this
   * instance's public address (server/lib/installerBaseUrl bestKnownPublicOrigin,
   * which server/lib/publicUrl turns into e-mailed links). False for a loopback
   * bind: the same address would be as dead in an e-mail as on the banner.
   */
  warmDirectOrigin: boolean;
  reason: "public-base-url" | "loopback-bind" | "no-address" | "direct";
}

export function describeBootReachability(input: BootReachabilityInput): BootReachability {
  const configured = (input.publicBaseUrl || "").trim();
  if (configured) {
    return {
      lines: [`Endpoints and phones should reach this instance at ${configured} (PUBLIC_BASE_URL)`],
      advertised: [configured],
      warmDirectOrigin: true,
      reason: "public-base-url",
    };
  }

  if (isLoopbackHost(input.bindHost)) {
    const own = (input.ownAddresses ?? []).filter((a) => !isLoopbackHost(a));
    const answersTo = own.length
      ? ` This host answers to ${own.slice(0, 3).join(", ")} — but on your reverse proxy's port, not this one.`
      : "";
    return {
      lines: [
        `The API listener is bound to ${input.bindHost} (loopback only), so nothing outside this host can reach ` +
        `port ${input.port} directly — that is what HOST=${input.bindHost} is for, with a reverse proxy in front.` +
        answersTo,
        `PUBLIC_BASE_URL is not set — set it to the proxy endpoint your endpoints and phones should dial. ` +
        `Until it is, installers, QR codes and e-mailed links have no address to offer, and this host will not ` +
        `invent one: it does not know your proxy's port.`,
      ],
      advertised: [],
      warmDirectOrigin: false,
      reason: "loopback-bind",
    };
  }

  if (input.candidates.length === 0) {
    return {
      lines: ["No routable network address found on this host — agents installed from here will have nothing to dial. Set PUBLIC_BASE_URL once this host has a network address."],
      advertised: [],
      warmDirectOrigin: true,
      reason: "no-address",
    };
  }

  const advertised = input.candidates.slice(0, 4);
  return {
    lines: [
      `Reachable from other machines at: ${advertised.join(", ")}`,
      "PUBLIC_BASE_URL is not set — set it to the address endpoints should use, so installers and mobile links stop depending on how you happen to be browsing.",
    ],
    advertised: [...advertised],
    warmDirectOrigin: true,
    reason: "direct",
  };
}

/**
 * The whole boot-banner decision, address resolution included — the one the
 * server runs and the one the gate exercises, so they cannot drift apart.
 *
 * A loopback bind resolves nothing and remembers nothing: `installerAddress
 * Candidates` is a DNS round trip whose answer this shape may not use, and
 * `refreshBestKnownPublicOrigin` would memoize a direct `host:port` origin that
 * `server/lib/publicUrl` then writes into e-mails.
 */
export async function resolveBootReachability(opts: {
  bindHost: string;
  port: string;
  publicBaseUrl?: string;
}): Promise<BootReachability> {
  const { installerAddressCandidates, refreshBestKnownPublicOrigin, ownRoutableAddresses } =
    await import("./installerBaseUrl");
  const loopbackOnly = isLoopbackHost(opts.bindHost) && !(opts.publicBaseUrl || "").trim();
  if (!loopbackOnly) await refreshBestKnownPublicOrigin("http", opts.port);
  return describeBootReachability({
    bindHost: opts.bindHost,
    port: opts.port,
    publicBaseUrl: opts.publicBaseUrl,
    candidates: loopbackOnly ? [] : (await installerAddressCandidates("http", opts.port)).map((c) => c.url),
    ownAddresses: ownRoutableAddresses().map((a) => a.address),
  });
}
