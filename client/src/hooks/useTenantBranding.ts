/**
 * The signed-in shell's tenant branding: colours and custom CSS applied for as
 * long as the shell is mounted, and the custom CSS watched by the attribution
 * guard (lib/attributionGuard.ts) for as long as it is applied.
 *
 * Three promises, each kept here:
 *   1. The tenant's styles leave with the shell. The apply effect returns the
 *      function that removes the <style> and the --brand-* properties, so on
 *      sign-out, on an expired session, or on the phone screens' frame, nothing
 *      the tenant wrote applies — the sign-in page's ExSIEM logo included.
 *   2. Custom CSS that hides the "Powered by ExSIEM" mark is removed — only the
 *      CSS; the logo, name and colours stay — and the rejection is returned so
 *      the shell can tell an admin why. The same CSS is not re-applied for the
 *      life of the shell; saving different CSS tries again.
 *   3. The check runs again whenever what the mark sits in changes: the route,
 *      the sidebar, the theme (and, inside the guard, the window size, the page's
 *      dialogs, hover and focus, and a timer).
 *
 * #StumpIndustriesLLC;)
 */
import { useEffect, useRef, useState } from "react";
import { BRAND_PRODUCT } from "@shared/brand";
import {
  applyTenantBranding, rejectionSentence, removeTenantCss, startAttributionGuard, TENANT_CSS_ID,
  type AttributionGuard, type Problem,
} from "@/lib/attributionGuard";

export interface TenantBranding { primaryColor?: string | null; accentColor?: string | null; customCss?: string | null }
export interface CssRejection { css: string; problems: Problem[]; sentence: string }

export function useTenantBranding(
  branding: TenantBranding | undefined,
  context: { location: string; collapsed: boolean; theme: string },
): CssRejection | null {
  const [rejected, setRejected] = useState<CssRejection | null>(null);
  const guard = useRef<AttributionGuard | null>(null);
  const loaded = !!branding;
  const primary = branding?.primaryColor ?? null;
  const accent = branding?.accentColor ?? null;
  const css = branding?.customCss ?? "";
  const cssAllowed = css !== "" && rejected?.css !== css;

  // Apply; the cleanup takes all of it away again (promise 1).
  useEffect(() => {
    if (!loaded) return;
    return applyTenantBranding(document, { primaryColor: primary, accentColor: accent, customCss: cssAllowed ? css : null });
  }, [loaded, primary, accent, css, cssAllowed]);

  // Watch the applied sheet (promise 2). Same inputs as the effect above, which
  // runs first and replaces the <style> whenever they change.
  useEffect(() => {
    if (!loaded || !cssAllowed) return;
    const style = document.getElementById(TENANT_CSS_ID);
    if (!(style instanceof HTMLStyleElement)) return;
    const g = startAttributionGuard(document, style, (problems) => {
      removeTenantCss(document);
      const sentence = rejectionSentence(problems);
      console.warn(`[${BRAND_PRODUCT}] ${sentence}`, problems);
      setRejected({ css, problems, sentence });
    });
    guard.current = g;
    return () => { g.stop(); if (guard.current === g) guard.current = null; };
  }, [loaded, primary, accent, css, cssAllowed]);

  // Promise 3.
  const { location, collapsed, theme } = context;
  useEffect(() => { guard.current?.recheck(); }, [location, collapsed, theme]);

  return rejected && rejected.css === css ? rejected : null;
}
