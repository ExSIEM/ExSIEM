/**
 * The browser tab's title for a route.
 *
 * WHAT WAS WRONG. Nothing in client/src ever assigned document.title, so every
 * tab read "ExSIEM - Open Source Cybersecurity Platform" (client/index.html):
 * an analyst with a case, an offense and Log Search open could not tell them
 * apart in the tab strip, in history, or in a bookmark.
 *
 * WHAT IT IS NOW. "<Page> · ExSIEM", with a record id where the route carries
 * one ("Cases · 9f3c1a2b · ExSIEM"), built from the same titleCaseRoute the
 * shell's header uses, so the tab and the header never disagree. Pure, so
 * the gate can run it without a DOM.
 *
 * #StumpIndustriesLLC;)
 */
// Relative, not "@/": the gate imports this module under tsx, which does not
// resolve the bundler alias; the page code resolves either form.
import { titleCaseRoute } from "./navigation";

export const APP_TITLE = "ExSIEM";

/** A short, readable form of a record id: the first 8 characters of a UUID, or the id itself when it is short. */
export function shortRecordId(segment: string): string {
  const s = decodeURIComponent(segment);
  return /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(s) ? s.slice(0, 8) : s.slice(0, 24);
}

/**
 * The second path segment names a record when it is not itself a page word:
 * `/cases/9f3c…` → "9f3c1a2b", `/offenses/new` → none, `/settings/users` → none.
 */
export function recordIdFromPath(path: string): string | null {
  const segs = path.replace(/^\/+/, "").split("?")[0].split("#")[0].split("/").filter(Boolean);
  if (segs.length < 2) return null;
  const candidate = segs[1];
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(candidate)) return shortRecordId(candidate);
  if (/^\d+$/.test(candidate)) return candidate;
  return null;
}

export function documentTitleFor(path: string): string {
  const page = titleCaseRoute(path);
  const id = recordIdFromPath(path);
  return id ? `${page} · ${id} · ${APP_TITLE}` : `${page} · ${APP_TITLE}`;
}
