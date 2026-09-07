/**
 * Absolute URL for a link that leaves the browser — an e-mail, a push
 * notification, a chat message.
 *
 * Scheduled-report and compliance mails rendered `/api/reports/<id>/download`
 * verbatim as the href; in a mail client a relative path resolves to nothing,
 * so every "Download report" button was dead. PUBLIC_BASE_URL is the setting
 * the mobile QR code and the agent installer already use for exactly this
 * question ("what address do things outside this page reach me at?"). When it
 * is unset the path is returned unchanged and the caller decides whether a
 * relative link is worth sending.
 */
export function publicUrlFor(path: string): string {
  const base = (process.env.PUBLIC_BASE_URL || "").trim().replace(/\/+$/, "");
  if (!base || !/^https?:\/\//i.test(base)) return path;
  if (/^https?:\/\//i.test(path)) return path;
  return base + (path.startsWith("/") ? path : `/${path}`);
}

/** True when PUBLIC_BASE_URL is set to something a mail client can open. */
export function publicUrlConfigured(): boolean {
  return /^https?:\/\//i.test((process.env.PUBLIC_BASE_URL || "").trim());
}
