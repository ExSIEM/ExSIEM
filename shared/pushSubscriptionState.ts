/**
 * Is this phone's push subscription one the server can still deliver to?
 *
 * A browser-side subscription is not an enabled device. It is bound to the
 * application server key it was created with, and it is only worth anything
 * while the server still holds its endpoint. Both can silently stop being
 * true while the page keeps saying "Offense alerts enabled":
 *
 *   - The server signs with a different VAPID key than the one the phone
 *     subscribed under. With VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY unset the
 *     server mints an ephemeral pair at every boot, so every restart did this
 *     to every phone. The push service then refuses every send (403), and the
 *     phone never learns.
 *   - The server dropped the endpoint: the push service answered 410/404 (the
 *     subscription expired or was rotated), the key mismatch above, or the
 *     database was reset.
 *
 * The verdict here is what the Mobile App shows instead, with the reason and
 * a Re-enable action. Pure and shared with the gate, as shared/deploymentOrigin
 * is, so the decision is tested without a browser.
 */

/** base64url text (padding optional) to bytes. Browser and Node alike: atob is global in both. */
export function base64UrlToBytes(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.trim().replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const raw = atob(padded);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function keyBytes(key: ArrayBuffer | ArrayBufferView | string | null | undefined): Uint8Array | null {
  if (key === null || key === undefined) return null;
  try {
    if (typeof key === "string") return key ? base64UrlToBytes(key) : null;
    if (ArrayBuffer.isView(key)) return new Uint8Array(key.buffer, key.byteOffset, key.byteLength);
    return new Uint8Array(key);
  } catch {
    return null; // not a key at all: never a match, never a throw on the page
  }
}

/** True when the subscription's application server key is the key the server reports. */
export function pushKeysMatch(browserKey: ArrayBuffer | ArrayBufferView | string | null | undefined, serverKey: string): boolean {
  const a = keyBytes(browserKey);
  const b = keyBytes(serverKey);
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export interface PushVerdict {
  state: "none" | "enabled" | "stale";
  /** Why the subscription is stale, in the words the page shows. */
  reason?: string;
}

export const STALE_KEY_REASON =
  "The server's push signing key changed since this device subscribed, so its sends are refused. " +
  "(Set VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY on the server so the key survives a restart.)";
export const STALE_UNREGISTERED_REASON =
  "The server no longer holds this device's subscription — the push service rejected it, or it was reset.";

/**
 * The verdict for one device. `serverKey` and `registeredEndpoints` are what
 * the server reports now; either may be unknown (null) when the request
 * failed, in which case that check is skipped rather than invented.
 */
export function pushSubscriptionVerdict(args: {
  endpoint: string | null | undefined;
  browserKey: ArrayBuffer | ArrayBufferView | string | null | undefined;
  serverKey: string | null | undefined;
  registeredEndpoints: string[] | null | undefined;
}): PushVerdict {
  if (!args.endpoint) return { state: "none" };
  if (args.serverKey && args.browserKey !== null && args.browserKey !== undefined && !pushKeysMatch(args.browserKey, args.serverKey)) {
    return { state: "stale", reason: STALE_KEY_REASON };
  }
  if (Array.isArray(args.registeredEndpoints) && !args.registeredEndpoints.includes(args.endpoint)) {
    return { state: "stale", reason: STALE_UNREGISTERED_REASON };
  }
  return { state: "enabled" };
}

/**
 * An iPhone or iPad. iPadOS 13+ presents itself as a Mac in the user agent
 * (`Macintosh`) and only its touch points give it away; a desktop Mac has none.
 * Used to show the Add-to-Home-Screen hint that `beforeinstallprompt`, which
 * iOS never fires, shows everywhere else.
 */
export function isIosDevice(userAgent: string, platform: string, maxTouchPoints: number): boolean {
  if (/iPhone|iPad|iPod/i.test(userAgent) || /iPhone|iPad|iPod/i.test(platform)) return true;
  return /Mac/i.test(platform) && maxTouchPoints > 1;
}
