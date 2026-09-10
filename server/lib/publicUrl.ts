import { bestKnownPublicOrigin } from "./installerBaseUrl";

/**
 * Absolute URL for a link that leaves the browser — an e-mail, a push
 * notification, a chat message.
 *
 * Scheduled-report and compliance mails rendered `/api/reports/<id>/download`
 * verbatim as the href; in a mail client a relative path resolves to nothing,
 * so every "Download report" button was dead. PUBLIC_BASE_URL is the setting
 * the mobile QR code and the agent installer already use for exactly this
 * question ("what address do things outside this page reach me at?"). When it
 * is unset, this host's own resolved address is used instead — see
 * bestKnownPublicOrigin — and only a host with nothing routable at all still
 * gets the bare path back.
 */
export function publicUrlFor(path: string): string {
  // PUBLIC_BASE_URL first; then this host's own routable address, which the
  // resolver worked out at boot (server/lib/installerBaseUrl.ts).
  //
  // The fallback is new, and it closes a gap the original version of this file
  // described as the caller's problem: a scheduler has no request to derive an
  // address from, so with PUBLIC_BASE_URL unset — the default — every "Download
  // report" link in every scheduled e-mail was a root-relative path, which a
  // mail client resolves to nothing. This host's LAN address or DNS name is not
  // as good as a configured public URL, but it is an address, and a recipient
  // on the same network can open it. Still null on a host with nothing routable,
  // where the old behaviour stands.
  const base = bestKnownPublicOrigin();
  if (!base || !/^https?:\/\//i.test(base)) return path;
  if (/^https?:\/\//i.test(path)) return path;
  return base + (path.startsWith("/") ? path : `/${path}`);
}

/**
 * True when a link built by publicUrlFor will be absolute — i.e. openable from
 * outside the page that produced it. Not the same as "PUBLIC_BASE_URL is set":
 * a resolved host address also satisfies it, and callers ask this question to
 * decide whether sending a link is worth it, not to audit configuration.
 */
export function publicUrlConfigured(): boolean {
  return /^https?:\/\//i.test(bestKnownPublicOrigin() ?? "");
}
