/**
 * The address to put in front of an operator who is about to give it to another
 * machine.
 *
 * `window.location.origin` answers a different question than these pages ask.
 * It is where THIS browser is pointed; a syslog forwarder, a Fluent Bit agent, a
 * webhook sender and a curl line on another host all need where THAT machine
 * should connect. The two coincide often enough that the difference went
 * unnoticed until they did not: an administrator working on the ExSIEM box sees
 * `http://127.0.0.1:5000`, and every "copy this endpoint URL" button on every
 * page handed out an address that means "yourself" to whatever pastes it.
 *
 * That is the same defect the agent installer had (see
 * server/lib/installerBaseUrl.ts), and it resolves through the same code: this
 * hook asks the server what OTHER devices reach it at, and falls back to the
 * browser origin only when the browser origin is one another device could use.
 *
 * Renders correctly before the request lands: the local classifier decides
 * whether the browser origin is usable, so nothing flashes a loopback address
 * and then corrects itself.
 */
import { useQuery } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { assessMobileUrl } from "@/lib/deploymentOrigin";

interface PublicAddressResponse {
  url?: string;
  source?: "override" | "PUBLIC_BASE_URL" | "request" | "dns-name" | "interface";
  reachable?: boolean;
  note?: string;
  guidance?: string[];
  candidates?: Array<{ url: string; kind: string; detail: string }>;
  error?: string;
}

export interface ExternalAddress {
  /** The address to display and copy. Never a loopback one unless nothing else exists. */
  origin: string;
  /** What this browser is pointed at. */
  browserOrigin: string;
  /** Another machine could reach `origin`. */
  reachable: boolean;
  /** `origin` is not what the address bar says — worth telling the operator. */
  differs: boolean;
  /** Where `origin` came from, in the operator's terms. Empty until the query lands. */
  note: string;
  /** What is wrong and what to do about it. Empty when nothing is. */
  problems: string[];
}

export function useExternalAddress(): ExternalAddress {
  const browserOrigin = typeof window !== "undefined" ? window.location.origin : "";
  const local = assessMobileUrl(browserOrigin);

  const q = useQuery<PublicAddressResponse>({
    queryKey: ["/api/system/public-address"],
    queryFn: () => apiJson("/api/system/public-address"),
    // The answer changes when a NIC or PUBLIC_BASE_URL does, not between page
    // views. One request per session is plenty.
    staleTime: 10 * 60_000,
    retry: false,
  });

  const served = q.data?.url;
  // Prefer the server's answer whenever the browser's own address cannot leave
  // this machine. When the browser origin IS usable it wins, because it is the
  // address this operator demonstrably reaches ExSIEM at — a server that
  // resolved something else (a second NIC, a DNS name) is not more correct, and
  // switching under them would be surprising.
  const origin = local.usableForQr ? browserOrigin : (served || browserOrigin);
  const reachable = local.usableForQr || Boolean(q.data?.reachable);

  const problems: string[] = [];
  if (!local.usableForQr) {
    if (served && served !== browserOrigin) {
      problems.push(
        `You are viewing ExSIEM at ${browserOrigin}, which means "this machine" to anything you paste it into. ` +
        `The address below is what other devices on your network reach this instance at.`,
      );
    } else {
      problems.push(
        `You are viewing ExSIEM at ${browserOrigin}. That address means "this machine" to whatever you paste it into, ` +
        `so it will not work in a forwarder, firewall or script running anywhere else.`,
      );
    }
    problems.push("Set PUBLIC_BASE_URL to the address other devices should use, and these examples will use it everywhere.");
  }

  return {
    origin,
    browserOrigin,
    reachable,
    differs: Boolean(origin && browserOrigin && origin !== browserOrigin),
    note: q.data?.note ?? "",
    problems,
  };
}
