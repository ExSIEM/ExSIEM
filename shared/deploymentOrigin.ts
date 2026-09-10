/**
 * Is an address one that ANOTHER device can use?
 *
 * Shared by the browser and the server on purpose. It began as a client-only
 * helper for the Mobile App page; the agent installer had the same defect and
 * could not reuse it, so `server/routes.ts` grew its own unguarded copy of the
 * question and answered it wrong (see server/lib/installerBaseUrl.ts).
 *
 *
 * B54-UX-006: the Mobile App page built its QR code from
 * `${window.location.origin}/mobile` with no branch for where that origin
 * points. On the common first-run self-hosted setup — an administrator opening
 * ExSIEM at http://127.0.0.1:5003 — it encoded exactly that, so a scanning
 * phone resolved 127.0.0.1 to ITSELF and the polished install flow could not
 * work by construction. The page then told the operator to enable offense push
 * alerts, which additionally require a secure context on the phone.
 *
 * Two different questions get conflated when this is done ad hoc, so they are
 * separated here:
 *
 *   • REACHABILITY — can a different device on the network resolve this host?
 *     Loopback and the unspecified address cannot leave the machine. A private
 *     LAN address can, but only from inside that network.
 *   • SECURE CONTEXT — will the phone give the page service workers, install
 *     prompts and push? That needs HTTPS; the localhost exemption browsers make
 *     is worthless here precisely because the phone is not the same machine.
 *
 * Used by the mobile install page (which QR code to draw, or whether to draw
 * one at all) and by the mobile dashboard (whether "Enable Offense Alerts" can
 * possibly succeed). Pure functions over a URL string: no DOM, no network — the
 * reachability PROBE lives at the call site, since only it knows what to fetch.
 */

export type OriginClass =
  | "loopback"      // 127.0.0.0/8, ::1, localhost — never reachable from another device
  | "unspecified"   // 0.0.0.0, [::] — a bind address, not an address to dial
  | "private-lan"   // RFC1918 / link-local / .local — reachable from the same network only
  | "public"        // anything else: a routable host or public DNS name
  | "invalid";      // not a parseable absolute http(s) URL

/** Classify a bare hostname (no port, no brackets stripped for you). */
export function classifyHost(rawHost: string): OriginClass {
  const host = (rawHost || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return "invalid";

  if (host === "localhost" || host.endsWith(".localhost")) return "loopback";
  if (host === "::1") return "loopback";
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) return "loopback";

  if (host === "0.0.0.0" || host === "::" || host === "0") return "unspecified";

  // RFC1918 + carrier-grade NAT + link-local + mDNS names a phone can only
  // resolve on the same network segment.
  if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) return "private-lan";
  if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(host)) return "private-lan";
  if (/^172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$/.test(host)) return "private-lan";
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}$/.test(host)) return "private-lan";
  if (/^169\.254\.\d{1,3}\.\d{1,3}$/.test(host)) return "private-lan";
  if (/^f[cd][0-9a-f]{2}:/.test(host) || /^fe80:/.test(host)) return "private-lan";
  if (host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".lan")) return "private-lan";
  // A bare single-label hostname ("exsiem-box") only resolves via local DNS/mDNS.
  if (!host.includes(".") && !host.includes(":")) return "private-lan";

  return "public";
}

export interface MobileUrlAssessment {
  /** The normalized origin, or null when the input could not be parsed. */
  origin: string | null;
  originClass: OriginClass;
  /** https (a secure context on the phone). */
  secure: boolean;
  /** A different device could at least route to this host. */
  reachableFromAnotherDevice: boolean;
  /**
   * The phone will get service workers, "Add to Home Screen" and push. HTTPS
   * only: the localhost secure-context exemption applies to the DEVICE opening
   * the page, which is never the case for a scanned QR code.
   */
  pwaCapable: boolean;
  /** Worth encoding into a QR code at all. */
  usableForQr: boolean;
  /** What is wrong, in the operator's terms. Empty when nothing is. */
  problems: string[];
  /** What to do about it. */
  guidance: string[];
}

/**
 * Assess a candidate mobile URL — the browser origin, a configured
 * PUBLIC_BASE_URL, or an address the operator typed into the page.
 */
export function assessMobileUrl(rawUrl: string | null | undefined): MobileUrlAssessment {
  const base: MobileUrlAssessment = {
    origin: null, originClass: "invalid", secure: false,
    reachableFromAnotherDevice: false, pwaCapable: false, usableForQr: false,
    problems: [], guidance: [],
  };
  if (!rawUrl || !rawUrl.trim()) {
    return { ...base, problems: ["No address to send the phone to."], guidance: ["Enter the URL this ExSIEM instance is reachable at from your phone."] };
  }

  let u: URL;
  try { u = new URL(rawUrl.trim()); } catch {
    return {
      ...base,
      problems: [`"${rawUrl.trim()}" is not a valid URL.`],
      guidance: ["Include the scheme and port, e.g. https://siem.example.com or http://192.168.1.10:5000"],
    };
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    return {
      ...base,
      problems: [`${u.protocol} is not a scheme a phone browser can open.`],
      guidance: ["Use an http:// or https:// address."],
    };
  }

  const originClass = classifyHost(u.hostname);
  const secure = u.protocol === "https:";
  const reachable = originClass === "private-lan" || originClass === "public";
  const pwaCapable = secure && reachable;
  const problems: string[] = [];
  const guidance: string[] = [];

  if (originClass === "loopback") {
    problems.push(`${u.origin} is a loopback address. A phone that scans it resolves ${u.hostname} to ITSELF, not to this ExSIEM host — the link cannot work from another device.`);
    guidance.push("Use the address your phone can reach: this host's LAN IP (e.g. http://192.168.1.10:5000) or the public hostname your reverse proxy serves.");
  } else if (originClass === "unspecified") {
    problems.push(`${u.origin} is a bind address, not an address to dial. It identifies every interface on this host and resolves to nothing useful from a phone.`);
    guidance.push("Use the host's actual LAN IP or public hostname instead.");
  } else if (originClass === "private-lan") {
    guidance.push("This is a private address: the phone must be on the same network (Wi-Fi, not cellular) to reach it.");
  }

  if (!secure && reachable) {
    problems.push(`${u.origin} is served over plain HTTP. Phone browsers withhold service workers, "Add to Home Screen" and push notifications outside a secure context, so the app can be opened but not installed and offense alerts cannot be enabled.`);
    guidance.push("Put ExSIEM behind HTTPS (a reverse proxy with a certificate) and set PUBLIC_BASE_URL to that address.");
  }

  return {
    origin: u.origin,
    originClass,
    secure,
    reachableFromAnotherDevice: reachable,
    pwaCapable,
    usableForQr: reachable,
    problems,
    guidance,
  };
}

/** `${origin}/mobile`, the destination the QR code encodes. */
export function mobileDestination(origin: string): string {
  return `${origin.replace(/\/+$/, "")}/mobile`;
}
