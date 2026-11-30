/**
 * Which screens are the phone app, and where the installed app opens.
 *
 * The phone dashboard (/mobile) and the install pages are whole-screen phone
 * UIs with their own header and bottom nav. They were mounted inside the
 * desktop AppShell, so on an iPhone the "mobile" dashboard got 166 of 390
 * pixels beside a 224-pixel desktop sidebar, under the desktop top bar, with
 * its fixed bottom nav drawn over the sidebar. They render without the shell.
 *
 * The installed app (Add to Home Screen) launches at the manifest's start_url,
 * "/", which is the desktop home. On a phone the app's home is the phone
 * dashboard, where "Enable Offense Alerts" lives; desktop installs keep "/".
 *
 * Pure, so the gate checks the decisions without a browser.
 */

/** /mobile, /mobile-app and /mobile-install — and nothing that merely starts with "mobile". */
export const PHONE_ROUTE_RE = /^\/mobile(?:-app|-install)?(?:[/?#]|$)/;

export function isPhoneRoute(path: string): boolean {
  return PHONE_ROUTE_RE.test(path);
}

/** A phone-width viewport: the width at which the desktop shell stops fitting. */
export const PHONE_MAX_WIDTH_QUERY = "(max-width: 767px)";

/**
 * Is this a phone's browser? Asked of the browser, not of the window: a desktop
 * window dragged narrow is still a desktop, and a phone turned on its side
 * (844 px on an iPhone) is still a phone. Width alone got both wrong.
 *
 * Chromium says so outright (userAgentData.mobile — false on Android tablets).
 * Safari and Firefox do not, so the user agent decides: iPhone and iPod, and
 * Android only with the "Mobile" token phones carry and tablets omit. An iPad
 * is not a phone; it reports itself as a Mac and is given the desktop.
 */
export function isPhoneUserAgent(a: { ua: string; uaMobile?: boolean | null }): boolean {
  if (typeof a.uaMobile === "boolean") return a.uaMobile;
  const ua = a.ua || "";
  if (/iPad|Tablet/i.test(ua)) return false;
  if (/iPhone|iPod/.test(ua)) return true;
  if (/Android/i.test(ua)) return /Mobile/i.test(ua);
  return /Windows Phone|IEMobile|BlackBerry|BB10|Opera Mini|Mobile.*Firefox/i.test(ua);
}

/** The phone layout applies on a phone's browser, and wherever the desktop shell cannot fit. */
export function usesPhoneLayout(a: { phone: boolean; narrow: boolean }): boolean {
  return a.phone || a.narrow;
}

/** The installed app was opened on a phone at "/": show the phone dashboard instead. */
export function shouldOpenPhoneDashboard(a: { path: string; standalone: boolean; phone: boolean }): boolean {
  return a.path === "/" && a.standalone && a.phone;
}

/**
 * The desktop sidebar's starting state when the user has never toggled it on
 * this device: collapsed to its icon rail at phone width, so the pages the
 * phone dashboard's tabs open (alerts, offenses, playbooks) get the screen.
 */
export function defaultSidebarCollapsed(stored: string | null, narrow: boolean): boolean {
  if (stored === "true") return true;
  if (stored === "false") return false;
  return narrow;
}

/** True when running as an installed home-screen app (any platform; iOS also sets navigator.standalone). */
export function isStandaloneDisplay(): boolean {
  if (typeof window === "undefined") return false;
  try {
    return window.matchMedia("(display-mode: standalone)").matches || (navigator as any).standalone === true;
  } catch {
    return false;
  }
}

export function isPhoneBrowser(): boolean {
  if (typeof navigator === "undefined") return false;
  try {
    const hinted = (navigator as any).userAgentData?.mobile;
    return isPhoneUserAgent({ ua: navigator.userAgent || "", uaMobile: typeof hinted === "boolean" ? hinted : null });
  } catch {
    return false;
  }
}

export function isPhoneWidth(): boolean {
  if (typeof window === "undefined") return false;
  try { return window.matchMedia(PHONE_MAX_WIDTH_QUERY).matches; } catch { return false; }
}

/**
 * How the desktop sidebar sits beside the page (EXSIEM-110-R05). At phone
 * width it never takes layout width: collapsed it is hidden (the top bar's
 * toggle opens it), expanded it overlays the page. A desktop session resized
 * to 390 px kept its 224-px sidebar beside the page and left the search input
 * 100 px wide.
 */
export function sidebarPresentation(narrow: boolean, collapsed: boolean): "full" | "rail" | "hidden" | "overlay" {
  if (!narrow) return collapsed ? "rail" : "full";
  return collapsed ? "hidden" : "overlay";
}
