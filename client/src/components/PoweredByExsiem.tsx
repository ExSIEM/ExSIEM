/**
 * "Powered by ExSIEM" — the ExSIEM mark at the foot of the signed-in sidebar.
 *
 * WHY IT EXISTS. A tenant admin can rebrand the shell (/branding): their logo
 * and name in the sidebar header, their colours, and free-form custom CSS. The
 * header logo used to REPLACE the only ExSIEM mark the signed-in app had, and
 * custom CSS could hide anything left — so a rebranded tenant showed no sign
 * of ExSIEM at all. The product owner's decision: co-branding, not removal.
 * The tenant keeps its own identity in the header; this mark stays, for every
 * role, on every page, branded or not, sidebar expanded or collapsed.
 *
 * HOW IT RESISTS TENANT CSS.
 *   · Every property is pinned inline: `all: initial` on the root (nothing the
 *     tenant sets on an ancestor is inherited into it) and `all: unset` on its
 *     parts (they inherit from the root only). An inline declaration beats
 *     every ordinary stylesheet rule, so only a tenant `!important` rule can
 *     restyle the mark — and the runtime guard (lib/attributionGuard.ts)
 *     compares the mark's computed style with and without the tenant sheet and
 *     drops the sheet when it does.
 *   · Its colours are literals chosen per theme, never CSS variables — a tenant
 *     can redefine a variable without `!important`.
 *   · It carries its own opaque background, so its text contrast does not
 *     depend on the sidebar colour a tenant may legitimately change.
 *   · The shield is an SVG data URI in an <img>: bundled, never a URL a tenant
 *     controls, and the page's CSS cannot reach the paths inside it.
 * What the pinning cannot stop — an ancestor hidden, shrunk, clipped, moved
 * off-screen or covered — is the guard's job, not this component's.
 *
 * #StumpIndustriesLLC;)
 */
import type { CSSProperties } from "react";
import {
  BRAND_ATTRIBUTION, BRAND_ATTRIBUTION_ATTR, BRAND_ATTRIBUTION_ID, BRAND_POWERED_BY, BRAND_PRODUCT,
} from "@shared/brand";

/**
 * The ExSIEM shield (client/public/exsiem-icon.png) drawn as a 24×24 vector: the
 * left half filled cyan-to-teal, the right half outlined with its inner shield
 * and web lines. The PNG is a 269 KB photo-sized JPEG on a white square — too
 * heavy to inline and wrong on a dark rail.
 */
export const EXSIEM_SHIELD_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">' +
  '<defs><linearGradient id="g" x1="0" y1="0" x2="0.4" y2="1">' +
  '<stop offset="0" stop-color="#14c2e3"/><stop offset="1" stop-color="#18a891"/></linearGradient></defs>' +
  '<path d="M12 1.6 3.4 4.8v6.4c0 5.5 3.6 9.6 8.6 11.3z" fill="url(#g)"/>' +
  '<path d="M12 1.6l8.6 3.2v6.4c0 5.5-3.6 9.6-8.6 11.3" fill="none" stroke="url(#g)" stroke-width="1.5" stroke-linejoin="round"/>' +
  '<path d="M12 5.6l5.3 2v3.6c0 3.6-2.1 6.2-5.3 7.4M17.3 7.6l3.3-2.8M12 12.3l7.4 4" fill="none" stroke="url(#g)" stroke-width="1.2" stroke-linecap="round"/>' +
  "</svg>";

export const EXSIEM_SHIELD_DATA_URI = `data:image/svg+xml,${encodeURIComponent(EXSIEM_SHIELD_SVG)}`;

/**
 * Literal colours for the surface the mark sits on (see the header: never a
 * variable a tenant can redefine). The sidebar is dark in both themes
 * (--sidebar-background has one value), so the shell always asks for "dark".
 */
const PALETTE = {
  dark: { bg: "#0f172a", border: "#1e293b", text: "#94a3b8", strong: "#e2e8f0" },
  light: { bg: "#f8fafc", border: "#cbd5e1", text: "#475569", strong: "#0f172a" },
} as const;

const FONT = '"Inter Variable", "Inter", ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';

/** The root: reset EVERYTHING (cuts inheritance from tenant-styled ancestors), then state what it is. */
const pinRoot = (s: CSSProperties): CSSProperties => ({ all: "initial", ...s });
/** A part: inherit from the root only; every other property back to its initial value. */
const pinPart = (s: CSSProperties): CSSProperties => ({ all: "unset", ...s });

/** "Powered by " — the words before the product name, from the one string. */
const LEAD = BRAND_POWERED_BY.slice(0, BRAND_POWERED_BY.lastIndexOf(BRAND_PRODUCT));

/** Sizes the guard holds the mark to (lib/attributionGuard.ts reads these). */
export const ATTRIBUTION_LOGO_PX = { collapsed: 16, expanded: 14 } as const;

/**
 * `sample`: a picture of the mark for the Branding page — without its DOM hooks,
 * so the sidebar's mark stays the one element the guard measures (and the one
 * element with its id).
 */
export default function PoweredByExsiem({ collapsed, surface, sample = false }: { collapsed: boolean; surface: "light" | "dark"; sample?: boolean }) {
  const c = PALETTE[surface] ?? PALETTE.dark;
  const logo = collapsed ? ATTRIBUTION_LOGO_PX.collapsed : ATTRIBUTION_LOGO_PX.expanded;
  const hooks = sample ? {} : { id: BRAND_ATTRIBUTION_ID, "data-testid": BRAND_ATTRIBUTION_ID, [BRAND_ATTRIBUTION_ATTR]: "" } as Record<string, string>;
  return (
    <div
      {...hooks}
      data-collapsed={collapsed ? "true" : "false"}
      role="img"
      aria-label={BRAND_POWERED_BY}
      title={BRAND_ATTRIBUTION}
      style={pinRoot({
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        flexShrink: 0,
        alignSelf: "center",
        boxSizing: "border-box",
        margin: collapsed ? "8px 0 10px" : "6px 0 10px",
        padding: collapsed ? "0" : "3px 9px 3px 7px",
        width: collapsed ? "28px" : "max-content",
        height: collapsed ? "28px" : "22px",
        gap: "6px",
        borderRadius: collapsed ? "8px" : "999px",
        background: c.bg,
        border: `1px solid ${c.border}`,
        color: c.text,
        fontFamily: FONT,
        fontSize: "10px",
        lineHeight: "14px",
        fontWeight: 500,
        letterSpacing: "0.02em",
        whiteSpace: "nowrap",
        WebkitFontSmoothing: "antialiased",
        cursor: "default",
        userSelect: "none",
      })}
    >
      <img
        data-exsiem-attribution-part="logo"
        src={EXSIEM_SHIELD_DATA_URI}
        alt=""
        aria-hidden="true"
        width={logo}
        height={logo}
        draggable={false}
        style={pinPart({ display: "block", flexShrink: 0, width: `${logo}px`, height: `${logo}px` })}
      />
      {!collapsed && (
        <span data-exsiem-attribution-part="words" aria-hidden="true" style={pinPart({ display: "block" })}>
          {LEAD}
          <span style={pinPart({ fontWeight: 700, color: c.strong })}>{BRAND_PRODUCT}</span>
        </span>
      )}
    </div>
  );
}
