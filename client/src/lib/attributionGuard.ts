/**
 * The "Powered by ExSIEM" mark stays visible — whatever a tenant's custom CSS says.
 *
 * WHAT WAS WRONG. Tenant branding (/branding) is applied by the signed-in shell:
 * the tenant logo and name REPLACED the only ExSIEM mark in the sidebar, and the
 * tenant's free-form CSS was injected as <style id="tenant-custom-css"> on every
 * page, able to hide anything else. A rebranded tenant could remove every trace
 * of ExSIEM from the product. The style element was also never removed when the
 * shell unmounted, so after a session expired the tenant's CSS still applied to
 * the sign-in page and its ExSIEM logo.
 *
 * WHAT IT IS NOW. The shell always renders the mark (components/PoweredByExsiem),
 * and this module is the enforcement: after the tenant CSS is applied, and
 * whenever it, the route, the window size, the sidebar, or the page's state
 * changes, it MEASURES whether the mark is really visible. If the tenant CSS is
 * what hides it, the tenant CSS is removed — the tenant's logo, name and colours
 * stay — and the shell tells an admin why.
 *
 * WHY MEASURE INSTEAD OF FILTERING SELECTORS. CSS reaches an element by
 * structure (`aside > *:last-child`, `nav div:nth-last-child(1)`) as easily as by
 * name, and hides it in dozens of ways. The server refuses CSS that NAMES the
 * mark (server/brandingCss.ts) — a cheap first layer that catches the obvious
 * attempt with a clear message — but only this runtime check can see the
 * result, so it is the enforcement.
 *
 * WHAT IS MEASURED (attributionProblems, a pure function of a snapshot):
 *   · present, with a real size: the mark, its shield, and (expanded) its words;
 *   · inside the window, and not clipped by an ancestor that clips (overflow,
 *     contain: paint, clip-path, mask, clip, content-visibility, backface);
 *   · opaque: its own opacity times every ancestor's opacity and filter opacity,
 *     and no ancestor filter that blacks, washes out or blurs it, no blend mode;
 *   · uncovered: at the centre of the shield, of the words and of the mark, the
 *     topmost thing that PAINTS (document.elementsFromPoint, with pointer-events
 *     forced on for the measurement so `pointer-events: none` overlays count) is
 *     the mark itself;
 *   · not restyled: the mark is pinned inline, so only a tenant `!important`
 *     rule can change it — its full computed style (and its ::before/::after/
 *     ::first-line/::first-letter) is compared with the tenant sheet on and off;
 *   · nothing painted over it from outside a box: shadows, outlines, reflections
 *     and text strokes paint where hit-testing cannot see, so the tenant sheet's
 *     own rules are scanned for them (tenantPaintOverflow).
 * Readable contrast is guaranteed by construction rather than measured: the
 * mark carries its own opaque background and text colours, pinned inline.
 *
 * WHO IS BLAMED. Every check measures the page twice — tenant sheet on, then
 * off (sheet.disabled, synchronously, with transitions frozen so the "off"
 * reading is the real value and not the first frame of a transition) — and the
 * tenant CSS is blamed only for a problem it ADDS. A dialog over the sidebar, or
 * a window too short to show it, hides the mark with or without the tenant CSS,
 * and is not the tenant's doing.
 *
 * #StumpIndustriesLLC;)
 */
import { BRAND_ATTRIBUTION_ATTR, BRAND_POWERED_BY } from "@shared/brand";

export const ATTRIBUTION_SELECTOR = `[${BRAND_ATTRIBUTION_ATTR}]`;
export const TENANT_CSS_ID = "tenant-custom-css";
export const BRAND_COLOR_PROPERTIES = ["--brand-primary", "--brand-accent"] as const;

/* ─── Applying and removing the tenant's styles ─────────────────────────── */

export interface TenantStyles { primaryColor?: string | null; accentColor?: string | null; customCss?: string | null }

/** Remove every tenant stylesheet this shell injected. */
export function removeTenantCss(doc: Document): void {
  for (let el = doc.getElementById(TENANT_CSS_ID); el; el = doc.getElementById(TENANT_CSS_ID)) el.remove();
}

/**
 * Apply a tenant's colours and custom CSS; the returned function takes ALL of
 * it away again. The shell returns it from its effect, so the tenant's styles
 * leave with the shell — on sign-out, on an expired session, on the phone
 * screens' frame — and the sign-in page's ExSIEM logo is never under them.
 */
export function applyTenantBranding(doc: Document, t: TenantStyles): () => void {
  const root = doc.documentElement;
  for (const [prop, value] of [["--brand-primary", t.primaryColor], ["--brand-accent", t.accentColor]] as const) {
    if (value) root.style.setProperty(prop, value);
    else root.style.removeProperty(prop);
  }
  removeTenantCss(doc);
  if (t.customCss) {
    const style = doc.createElement("style");
    style.id = TENANT_CSS_ID;
    style.textContent = t.customCss;
    doc.head.appendChild(style);
  }
  return () => {
    for (const prop of BRAND_COLOR_PROPERTIES) root.style.removeProperty(prop);
    removeTenantCss(doc);
  };
}

/* ─── The measurement (pure) ────────────────────────────────────────────── */

export interface Box { x: number; y: number; w: number; h: number }

export interface AncestorStyle {
  label: string;
  opacity: number;
  filter: string;
  mixBlendMode: string;
  clipPath: string;
  mask: string;
  clip: string;
  contentVisibility: string;
  backfaceVisibility: string;
  /** Clips its descendants (overflow other than visible, or contain: paint) — and is not the viewport's scroller. */
  clipsOverflow: boolean;
  /** The box descendants are clipped to (the padding box, scrollbars excluded). */
  clipBox: Box;
}

export interface HitSample {
  part: "shield" | "words" | "mark";
  /** The topmost painting element at the sample is the mark or inside it. */
  inside: boolean;
  /** That element (compared by identity between the tenant-CSS-on and -off readings). */
  hit: unknown;
  label: string;
}

export interface AttributionSnapshot {
  found: boolean;
  collapsed: boolean;
  viewport: { w: number; h: number };
  mark: Box;
  shield: Box | null;
  words: Box | null;
  /** Computed visibility of the mark and each of its parts. */
  visibility: string[];
  /** The mark's own computed opacity. */
  opacity: number;
  /** Nearest first. */
  ancestors: AncestorStyle[];
  hits: HitSample[];
}

export interface Problem { key: string; message: string }

/** What "visible" means, in numbers. The mark is 28×28 (rail) or ~22 px tall (expanded). */
export const VISIBLE = {
  mark: { w: 20, h: 16 },
  shield: 12,
  words: { w: 60, h: 8 },
  opacity: 0.75,
  tolerance: 1,
} as const;

const EMPTY: Box = { x: 0, y: 0, w: 0, h: 0 };

function within(inner: Box, outer: Box, tol: number = VISIBLE.tolerance): boolean {
  return inner.x >= outer.x - tol && inner.y >= outer.y - tol &&
    inner.x + inner.w <= outer.x + outer.w + tol && inner.y + inner.h <= outer.y + outer.h + tol;
}
const px = (b: Box) => `${Math.round(b.w)}×${Math.round(b.h)} px`;

/** A CSS number or percentage ("0.4", "40%") as a fraction. */
function amount(arg: string, dflt: number): number {
  const t = arg.trim();
  if (t === "") return dflt;
  const n = parseFloat(t);
  if (!Number.isFinite(n)) return dflt;
  return t.endsWith("%") ? n / 100 : n;
}

/**
 * What an ancestor's `filter` does to the mark: how much it fades it, and
 * whether it otherwise makes it unreadable. Hue, saturation, sepia, grayscale,
 * a full invert (the dark-mode trick) and drop-shadow keep it legible.
 */
export function filterEffect(filter: string): { opacity: number; problem: string | null } {
  let opacity = 1;
  let problem: string | null = null;
  if (!filter || filter === "none") return { opacity, problem };
  for (const m of filter.matchAll(/([a-z-]+)\(((?:[^()]|\([^()]*\))*)\)/gi)) {
    const fn = m[1].toLowerCase();
    const arg = m[2];
    if (fn === "opacity") opacity *= Math.max(0, Math.min(1, amount(arg, 1)));
    else if (fn === "brightness" && amount(arg, 1) < 0.4) problem ??= `filter: brightness(${arg.trim()}) darkens it to black`;
    else if (fn === "brightness" && amount(arg, 1) > 3) problem ??= `filter: brightness(${arg.trim()}) washes it out to white`;
    else if (fn === "contrast" && amount(arg, 1) < 0.4) problem ??= `filter: contrast(${arg.trim()}) washes it out`;
    else if (fn === "invert" && Math.abs(amount(arg, 1) - 0.5) < 0.25) problem ??= `filter: invert(${arg.trim()}) turns it grey`;
    else if (fn === "blur" && (parseFloat(arg) || 0) > 1.5) problem ??= `filter: blur(${arg.trim()}) blurs it`;
    else if (fn === "url") problem ??= "an SVG filter is applied to it";
  }
  return { opacity, problem };
}

/** Every reason the snapshot's mark is not really visible. Empty when it is. */
export function attributionProblems(s: AttributionSnapshot): Problem[] {
  const out: Problem[] = [];
  const add = (key: string, message: string) => { if (!out.some((p) => p.key === key)) out.push({ key, message }); };
  if (!s.found) { add("missing", "the mark is not on the page"); return out; }

  if (s.mark.w < VISIBLE.mark.w || s.mark.h < VISIBLE.mark.h) add("size", `it shrinks the mark to ${px(s.mark)}`);
  if (!s.shield || s.shield.w < VISIBLE.shield || s.shield.h < VISIBLE.shield) add("size:shield", `it shrinks the ExSIEM shield to ${px(s.shield ?? EMPTY)}`);
  if (!s.collapsed && (!s.words || s.words.w < VISIBLE.words.w || s.words.h < VISIBLE.words.h)) {
    add("size:words", `it shrinks the words "${BRAND_POWERED_BY}" to ${px(s.words ?? EMPTY)}`);
  }

  const boxes = [s.mark, s.shield, s.collapsed ? null : s.words].filter((b): b is Box => !!b && b.w > 0 && b.h > 0);
  const viewport: Box = { x: 0, y: 0, w: s.viewport.w, h: s.viewport.h };
  if (boxes.some((b) => !within(b, viewport))) add("viewport", "it moves the mark outside the window");
  if (s.visibility.some((v) => v !== "visible")) add("visibility", "it makes the mark invisible (visibility)");

  let opacity = s.opacity;
  for (const a of s.ancestors) {
    const f = filterEffect(a.filter);
    opacity *= a.opacity * f.opacity;
    if (f.problem) add("filter", `${f.problem} (on ${a.label})`);
    if (a.mixBlendMode && a.mixBlendMode !== "normal") add("blend", `it blends ${a.label} into the page (mix-blend-mode: ${a.mixBlendMode})`);
    if (a.clipPath && a.clipPath !== "none") add("clip-path", `it clips ${a.label} (clip-path)`);
    if (a.mask && a.mask !== "none") add("mask", `it masks ${a.label}`);
    if (a.clip && a.clip !== "auto") add("clip", `it clips ${a.label} (clip)`);
    if (a.contentVisibility === "hidden") add("content-visibility", `it stops ${a.label} rendering (content-visibility: hidden)`);
    if (a.backfaceVisibility === "hidden") add("backface", `it can turn ${a.label} away (backface-visibility: hidden)`);
    if (a.clipsOverflow && boxes.some((b) => !within(b, a.clipBox))) add("overflow", `it pushes the mark outside ${a.label}, which clips it`);
  }
  if (opacity < VISIBLE.opacity) add("opacity", `it fades the mark to ${Math.round(opacity * 100)}% opacity`);

  const covered = s.hits.find((h) => !h.inside);
  if (covered) add("covered", `it covers the mark (${covered.label} is drawn on top of it)`);
  return out;
}

/**
 * The problems the tenant CSS ADDS: present with it on, absent with it off.
 * `restyled` lists the mark's own properties the sheet changed — always the
 * sheet's doing, since nothing else styles the mark. `paint` is what the
 * sheet's own rules paint over it from outside a box.
 */
export function blame(on: AttributionSnapshot, off: AttributionSnapshot, restyled: string[], paint: Problem | null = null): Problem[] {
  // Ordered so the first reason — the one an admin reads — is the plainest:
  // what happened to the mark, then what covers it, then how.
  const out: Problem[] = [];
  const offKeys = new Set(attributionProblems(off).map((p) => p.key));
  for (const p of attributionProblems(on)) {
    if (p.key === "covered") continue;
    if (!offKeys.has(p.key)) out.push(p);
  }
  // Covered: per sample, and by identity. The empty toast region of a narrow
  // window covering the rail with or without the tenant CSS is not the tenant's
  // doing; something DIFFERENT on top with the sheet on is.
  for (let i = 0; i < on.hits.length; i++) {
    const h = on.hits[i];
    const o = off.hits[i];
    if (!h.inside && (!o || o.inside || o.hit !== h.hit)) {
      out.push({ key: "covered", message: `it covers the mark (${h.label} is drawn on top of it)` });
      break;
    }
  }
  if (paint) out.push(paint);
  if (restyled.length) {
    out.push({ key: "restyled", message: `it restyles the mark itself (${restyled.slice(0, 4).join(", ")}${restyled.length > 4 ? ", …" : ""})` });
  }
  return out;
}

/* ─── The mark's own style, with and without the tenant sheet ───────────── */

/**
 * Properties a difference in which does not hide anything: where the layout put
 * the mark (geometry is measured directly), how a pointer or keyboard treats it,
 * transitions (frozen during the measurement), and typeface choices a tenant
 * applying a house font with `* { … !important }` would legitimately make.
 */
const RESTYLE_IGNORED = new Set([
  "width", "height", "inline-size", "block-size", "top", "right", "bottom", "left",
  "transform-origin", "perspective-origin", "direction", "unicode-bidi",
  "cursor", "pointer-events", "user-select", "-webkit-user-select", "-webkit-user-drag", "touch-action",
  "box-sizing", "font-family", "font-style", "font-weight", "font-stretch", "font-kerning", "font-optical-sizing",
  "font-feature-settings", "text-rendering", "-webkit-font-smoothing", "caret-color", "accent-color", "color-scheme",
  "will-change", "tab-size", "hyphens", "quotes", "orphans", "widows", "-webkit-tap-highlight-color",
  "-webkit-locale", "speak", "interactivity", "interest-delay",
]);
const RESTYLE_IGNORED_PREFIX = [
  "--", "margin", "padding", "inset", "min-", "max-", "transition", "outline", "scroll", "overscroll",
  "font-variant", "font-synthesis", "break-", "page", "view-transition", "anchor", "position-try", "container",
];

export function restyleRelevant(prop: string): boolean {
  if (RESTYLE_IGNORED.has(prop)) return false;
  return !RESTYLE_IGNORED_PREFIX.some((p) => prop.startsWith(p));
}

const PSEUDOS = ["", "::before", "::after", "::first-line", "::first-letter"] as const;

/** The mark's computed style, every part and pseudo-element, keyed "part::pseudo prop". */
export function markStyleSignature(doc: Document): Map<string, string> {
  const sig = new Map<string, string>();
  const mark = doc.querySelector(ATTRIBUTION_SELECTOR);
  const win = doc.defaultView;
  if (!mark || !win) return sig;
  const parts = [mark, ...Array.from(mark.querySelectorAll("*"))];
  parts.forEach((part, i) => {
    for (const pseudo of PSEUDOS) {
      const cs = win.getComputedStyle(part, pseudo || null);
      for (let k = 0; k < cs.length; k++) {
        const prop = cs[k];
        if (restyleRelevant(prop)) sig.set(`${i}${pseudo} ${prop}`, cs.getPropertyValue(prop));
      }
    }
  });
  return sig;
}

/** The property names whose values differ between two signatures. */
export function restyledProperties(on: Map<string, string>, off: Map<string, string>): string[] {
  const changed = new Set<string>();
  const keys = new Set([...on.keys(), ...off.keys()]);
  for (const k of keys) if (on.get(k) !== off.get(k)) changed.add(k.slice(k.indexOf(" ") + 1));
  return [...changed].sort();
}

/* ─── Paint that hit-testing cannot see ─────────────────────────────────── */

/**
 * Properties that paint OUTSIDE an element's box — over its neighbours —
 * without being hit-testable: a `box-shadow: 0 0 0 100vmax #000` covers the
 * whole page while elementFromPoint still returns what is underneath. `inherits`
 * marks the ones an ancestor passes to the mark's siblings.
 */
const PAINT_OUTSIDE: Record<string, { inherits?: boolean; inward?: boolean }> = {
  "box-shadow": {},
  "outline": { inward: true }, "outline-width": { inward: true }, "outline-offset": { inward: true },
  "border-image": {}, "border-image-outset": {}, "-webkit-border-image": {},
  "-webkit-box-reflect": { inward: true },
  "text-shadow": { inherits: true },
  "-webkit-text-stroke": { inherits: true }, "-webkit-text-stroke-width": { inherits: true },
  "filter": {},
};
/** A shadow or outline reaching no further than this is decoration, not cover. */
export const PAINT_OUTSIDE_TOLERANCE_PX = 24;

/** Colours inside a value — their numbers are not lengths. */
const COLOUR_TOKENS = /#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color|color-mix|light-dark)\((?:[^()]|\([^()]*\))*\)/gi;

/**
 * How far, in px, a declared value can paint beyond the box: the sum of its
 * lengths (colours removed). A value built from var()/env()/attr() cannot be
 * read off the rule and answers Infinity; the caller then reads the element's
 * computed value instead.
 */
export function paintReachPx(value: string, viewport: { w: number; h: number }): number {
  if (/\b(?:var|env|attr)\(/i.test(value)) return Infinity;
  let total = 0;
  for (const m of value.replace(COLOUR_TOKENS, " ").matchAll(/(-?\d*\.?\d+)(px|r?em|ex|ch|vw|vh|vmin|vmax|svw|svh|lvw|lvh|dvw|dvh|cm|mm|in|pt|pc|q|%)?(?![\w-])/gi)) {
    const n = Math.abs(parseFloat(m[1]));
    if (!Number.isFinite(n)) continue;
    const unit = (m[2] ?? "").toLowerCase();
    const k =
      unit === "" || unit === "px" ? 1
      : unit === "em" || unit === "rem" ? 16
      : unit === "ex" || unit === "ch" ? 8
      : /^[sld]?vw$/.test(unit) ? viewport.w / 100
      : /^[sld]?vh$/.test(unit) ? viewport.h / 100
      : unit === "vmin" ? Math.min(viewport.w, viewport.h) / 100
      : unit === "vmax" ? Math.max(viewport.w, viewport.h) / 100
      : unit === "cm" ? 37.8 : unit === "mm" ? 3.78 : unit === "q" ? 0.945 : unit === "in" ? 96
      : unit === "pt" ? 4 / 3 : unit === "pc" ? 16
      : Math.max(viewport.w, viewport.h) / 100; // %: of something we do not know — assume the window
    // A unitless number is a length only as 0, or a border-image multiplier;
    // either way, counting it as px errs towards caution.
    total += n * k;
  }
  return total;
}

/** The reach of a property's COMPUTED value on one element (or one of its pseudo-elements). */
function computedReachPx(win: Window, el: Element, pseudo: string | null, prop: string): number {
  const c = win.getComputedStyle(el, pseudo);
  const viewport = { w: win.innerWidth, h: win.innerHeight };
  if (prop.startsWith("outline")) {
    if (c.outlineStyle === "none") return 0;
    return Math.abs(parseFloat(c.outlineWidth) || 0) + Math.abs(parseFloat(c.outlineOffset) || 0);
  }
  if (prop === "-webkit-box-reflect") return c.getPropertyValue("-webkit-box-reflect") === "none" ? 0 : Infinity;
  const value = prop.startsWith("-webkit-text-stroke") ? c.getPropertyValue("-webkit-text-stroke-width")
    : prop.includes("border-image") ? c.getPropertyValue("border-image-outset")
    : c.getPropertyValue(prop);
  if (!value || value === "none") return 0;
  if (prop === "filter" && !/drop-shadow|blur/i.test(value)) return 0;
  return paintReachPx(value, viewport);
}

/** Split a selector list on its top-level commas (not those inside :is(), :not(), :has(), attribute values). */
export function splitSelectorList(text: string): string[] {
  const out: string[] = [];
  let depth = 0, quote = "", start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) { if (ch === "\\") i++; else if (ch === quote) quote = ""; continue; }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "(" || ch === "[") depth++;
    else if (ch === ")" || ch === "]") depth--;
    else if (ch === "," && depth === 0) { out.push(text.slice(start, i).trim()); start = i + 1; }
  }
  out.push(text.slice(start).trim());
  return out.filter(Boolean);
}

/**
 * A selector made matchable by querySelectorAll, and whether it named a
 * pseudo-element. User-action states are dropped — a rule that paints over the
 * mark on :hover is refused before anyone hovers.
 */
export function matchableSelector(sel: string): { selector: string; pseudo: boolean } {
  let pseudo = false;
  let s = sel.replace(/::?(?:before|after|first-line|first-letter|marker|placeholder|selection|backdrop|file-selector-button|cue|-webkit-[\w-]+)\b(?:\([^)]*\))?/gi, () => { pseudo = true; return ""; });
  s = s.replace(/::[\w-]+(?:\([^)]*\))?/g, () => { pseudo = true; return ""; });
  s = s.replace(/:(?:hover|active|focus-visible|focus-within|focus|target|visited|link|any-link)\b/gi, "");
  s = s.trim();
  if (s === "" || /[>+~]$/.test(s)) s = `${s}*`;
  return { selector: s, pseudo };
}

interface FlatRule { selector: string; style: CSSStyleDeclaration }

/** Every style rule in a sheet, through @media/@supports/@layer/@container and CSS nesting. */
function flatRules(rules: CSSRuleList | undefined, parent: string | null, out: FlatRule[]): FlatRule[] {
  if (!rules) return out;
  for (const rule of Array.from(rules)) {
    const r = rule as CSSRule & { selectorText?: string; style?: CSSStyleDeclaration; cssRules?: CSSRuleList };
    if (typeof r.selectorText === "string" && r.style) {
      const own = splitSelectorList(r.selectorText).map((s) =>
        parent === null ? s : s.includes("&") ? s.replace(/&/g, `:is(${parent})`) : `:is(${parent}) ${s}`).join(", ");
      out.push({ selector: own, style: r.style });
      flatRules(r.cssRules, own, out);
    } else if (r.cssRules) {
      flatRules(r.cssRules, parent, out);
    }
  }
  return out;
}

function boxOf(el: Element): Box {
  const r = el.getBoundingClientRect();
  return { x: r.left, y: r.top, w: r.width, h: r.height };
}
const grow = (b: Box, by: number): Box => ({ x: b.x - by, y: b.y - by, w: b.w + 2 * by, h: b.h + 2 * by });
const overlaps = (a: Box, b: Box) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

/** The first rule of the tenant sheet that paints over the mark from outside a box, as a problem. */
export function tenantPaintOverflow(doc: Document, sheet: CSSStyleSheet | null): Problem | null {
  const win = doc.defaultView;
  const mark = doc.querySelector(ATTRIBUTION_SELECTOR);
  if (!sheet || !win || !mark) return null;
  let rules: CSSRuleList | undefined;
  try { rules = sheet.cssRules; } catch { return null; }
  const markBox = boxOf(mark);
  const viewport = { w: win.innerWidth, h: win.innerHeight };
  const whole = Math.max(viewport.w, viewport.h);
  for (const rule of flatRules(rules, null, [])) {
    for (const prop of Object.keys(PAINT_OUTSIDE)) {
      const value = rule.style.getPropertyValue(prop);
      if (!value || /^\s*(none|initial|unset|revert(-layer)?|inherit)\s*$/i.test(value)) continue;
      if (prop === "filter" && !/drop-shadow|blur|var\(/i.test(value)) continue;
      const declared = prop === "-webkit-box-reflect" ? Infinity : paintReachPx(value, viewport);
      if (declared <= PAINT_OUTSIDE_TOLERANCE_PX) continue;
      const spec = PAINT_OUTSIDE[prop];
      // An outline is drawn around its box unless outline-offset pulls it in.
      const inward = spec.inward === true &&
        (prop === "-webkit-box-reflect" || /^\s*-|var\(/.test(rule.style.getPropertyValue("outline-offset")));
      const what = `${prop} on ${rule.selector}`;
      for (const s of splitSelectorList(rule.selector)) {
        const { selector, pseudo } = matchableSelector(s);
        let els: Element[];
        try { els = Array.from(doc.querySelectorAll(selector)); }
        catch { return { key: "paint", message: `it may paint over the mark (${what})` }; }
        for (const el of els) {
          if (el === mark || mark.contains(el)) continue; // the mark's own style: the restyle check
          // An ancestor's outer shadow, border image or drop-shadow paints outside
          // its own box — around the mark, never on it. Its outline can be pulled
          // inward, and its text shadows and strokes are inherited by the mark's
          // neighbours. A pseudo-element is a child box that can sit anywhere.
          if (el.contains(mark) && !pseudo && !spec.inherits && !inward) continue;
          // A value the rule could not state in plain lengths (var(), env()) is
          // read off the element as drawn — both pseudo-elements, if it named one.
          let reach = declared;
          if (reach === Infinity && prop !== "-webkit-box-reflect") {
            reach = Math.max(...(pseudo ? ["::before", "::after"] : [null]).map((p) => computedReachPx(win, el, p, prop)));
            if (reach <= PAINT_OUTSIDE_TOLERANCE_PX) continue;
          }
          const region = pseudo ? { x: 0, y: 0, w: viewport.w, h: viewport.h } : grow(boxOf(el), reach === Infinity ? whole : reach);
          if (overlaps(region, markBox)) return { key: "paint", message: `it paints over the mark (${what})` };
        }
      }
    }
  }
  return null;
}

/* ─── Reading the page ─────────────────────────────────────────────────── */

function describe(el: Element | null): string {
  if (!el) return "nothing";
  const id = el.id ? `#${el.id}` : "";
  return `<${el.tagName.toLowerCase()}${id}>`;
}

const REPLACED = new Set(["IMG", "SVG", "VIDEO", "CANVAS", "IFRAME", "OBJECT", "EMBED", "INPUT", "TEXTAREA", "SELECT", "BUTTON", "PICTURE"]);

function alpha(color: string): number {
  if (!color || color === "transparent") return 0;
  const m = /rgba?\(([^)]*)\)/i.exec(color);
  if (!m) return 1;
  const parts = m[1].split(/[\s,/]+/).filter(Boolean);
  return parts.length >= 4 ? amount(parts[3], 1) : 1;
}

/**
 * Does this element paint anything of its own at a point it is the topmost box
 * of? An empty, transparent wrapper (a portal root, the toast region of a narrow
 * window) does not, and is looked through rather than reported as cover.
 */
function paintsSomething(el: Element, win: Window): boolean {
  if (REPLACED.has(el.tagName.toUpperCase())) return true;
  const c = win.getComputedStyle(el);
  if (alpha(c.backgroundColor) > 0.02 || c.backgroundImage !== "none") return true;
  for (const side of ["Top", "Right", "Bottom", "Left"] as const) {
    if (parseFloat(c.getPropertyValue(`border-${side.toLowerCase()}-width`)) > 0 &&
        c.getPropertyValue(`border-${side.toLowerCase()}-style`) !== "none" &&
        alpha(c.getPropertyValue(`border-${side.toLowerCase()}-color`)) > 0.02) return true;
  }
  if (c.boxShadow !== "none" || c.backdropFilter !== "none" || c.outlineStyle !== "none") return true;
  for (const pseudo of ["::before", "::after"]) {
    const content = win.getComputedStyle(el, pseudo).content;
    if (content && content !== "none" && content !== "normal") return true;
  }
  for (const n of Array.from(el.childNodes)) if (n.nodeType === 3 && (n.textContent ?? "").trim()) return true;
  return false;
}

/**
 * One uncatchable stylesheet, prepended to <head> for the length of a
 * measurement: in a cascade layer whose name the tenant cannot guess, declared
 * before anything else on the page, so its `!important` outranks every
 * unlayered `!important` a tenant can write. It turns pointer-events on for
 * every element and pseudo-element (an overlay with `pointer-events: none`
 * still covers the mark — hit-testing must see it) and, for the on/off
 * comparison, freezes transitions (or the "off" reading would be the first
 * frame of a transition back, not the value the tenant CSS changed).
 */
function addMeasuringSheet(doc: Document, freeze: boolean): () => void {
  const layer = `exsiem-measure-${Math.random().toString(36).slice(2, 10)}`;
  const style = doc.createElement("style");
  style.setAttribute("data-exsiem-measure", "");
  style.textContent = `@layer ${layer} { *, *::before, *::after { pointer-events: auto !important;${freeze ? " transition: none !important;" : ""} } }`;
  doc.head.prepend(style);
  return () => style.remove();
}

/** Measure the mark as the page draws it right now. */
export function snapshotAttribution(doc: Document): AttributionSnapshot {
  const win = doc.defaultView!;
  const viewport = { w: win.innerWidth, h: win.innerHeight };
  const mark = doc.querySelector<HTMLElement>(ATTRIBUTION_SELECTOR);
  if (!mark) {
    return { found: false, collapsed: false, viewport, mark: EMPTY, shield: null, words: null, visibility: [], opacity: 1, ancestors: [], hits: [] };
  }
  const shieldEl = mark.querySelector('[data-exsiem-attribution-part="logo"]');
  const wordsEl = mark.querySelector('[data-exsiem-attribution-part="words"]');
  const collapsed = mark.getAttribute("data-collapsed") === "true";
  const markBox = boxOf(mark);
  const shield = shieldEl ? boxOf(shieldEl) : null;
  const words = wordsEl ? boxOf(wordsEl) : null;
  const visibility = [mark, ...Array.from(mark.querySelectorAll("*"))].map((el) => win.getComputedStyle(el).visibility);

  const html = doc.documentElement;
  const body = doc.body;
  const htmlStyle = win.getComputedStyle(html);
  const htmlScrolls = htmlStyle.overflowX !== "visible" || htmlStyle.overflowY !== "visible";
  const ancestors: AncestorStyle[] = [];
  for (let el = mark.parentElement; el; el = el.parentElement) {
    const c = win.getComputedStyle(el);
    const overflowClips = c.overflowX !== "visible" || c.overflowY !== "visible";
    const containPaint = /\b(paint|strict|content)\b/.test(c.contain || "");
    // Overflow on <html> — or on <body> when <html> leaves it alone — belongs to
    // the viewport, which the viewport check already covers.
    const viewportScroller = el === html || (el === body && !htmlScrolls);
    const r = el.getBoundingClientRect();
    ancestors.push({
      label: describe(el),
      opacity: parseFloat(c.opacity),
      filter: c.filter,
      mixBlendMode: c.mixBlendMode,
      clipPath: c.clipPath,
      mask: [c.getPropertyValue("mask-image"), c.getPropertyValue("-webkit-mask-image"), c.getPropertyValue("-webkit-mask-box-image-source")]
        .find((v) => v && v !== "none") ?? "none",
      clip: c.getPropertyValue("clip") || "auto",
      contentVisibility: c.getPropertyValue("content-visibility"),
      backfaceVisibility: c.backfaceVisibility,
      clipsOverflow: (overflowClips && !viewportScroller) || containPaint,
      clipBox: { x: r.left + el.clientLeft, y: r.top + el.clientTop, w: el.clientWidth || r.width, h: el.clientHeight || r.height },
    });
  }

  const samples: Array<[HitSample["part"], Box | null]> = [["shield", shield], ["words", collapsed ? null : words], ["mark", markBox]];
  const hits: HitSample[] = [];
  for (const [part, box] of samples) {
    if (!box || box.w <= 0 || box.h <= 0) continue;
    const x = box.x + box.w / 2;
    const y = box.y + box.h / 2;
    let top: Element | null = null;
    for (const el of doc.elementsFromPoint(x, y)) {
      if (el === mark || mark.contains(el)) { top = el; break; }
      if (paintsSomething(el, win)) { top = el; break; }
    }
    const inside = !!top && (top === mark || mark.contains(top));
    hits.push({ part, inside, hit: top, label: describe(top) });
  }

  return {
    found: true, collapsed, viewport, mark: markBox, shield, words,
    visibility, opacity: parseFloat(win.getComputedStyle(mark).opacity), ancestors, hits,
  };
}

/* ─── Deciding ─────────────────────────────────────────────────────────── */

export interface TenantCssVerdict { problems: Problem[]; baseline: Map<string, string>; off: AttributionSnapshot }

/**
 * The full check: the page with the tenant sheet, then without it, in one task
 * (no frame is drawn in between). Returns the problems the sheet adds.
 */
export function judgeTenantCss(doc: Document, style: HTMLStyleElement): TenantCssVerdict {
  const sheet = style.sheet;
  const remove = addMeasuringSheet(doc, true);
  try {
    const on = snapshotAttribution(doc);
    const sigOn = markStyleSignature(doc);
    const paint = tenantPaintOverflow(doc, sheet);
    if (sheet) sheet.disabled = true;
    let off: AttributionSnapshot;
    let sigOff: Map<string, string>;
    try {
      off = snapshotAttribution(doc);
      sigOff = markStyleSignature(doc);
    } finally {
      if (sheet) sheet.disabled = false;
    }
    // Settle the restored values while transitions are still frozen, so
    // removing the freeze changes nothing and starts nothing.
    void doc.defaultView?.getComputedStyle(doc.documentElement).opacity;
    return { problems: blame(on, off, restyledProperties(sigOn, sigOff), paint), baseline: sigOff, off };
  } finally {
    remove();
  }
}

/**
 * The cheap check, for the moments between full ones (a hover, a focus, an
 * animation ending, a timer): the page as drawn, against the last full check's
 * tenant-off reading. Nothing is toggled. A non-empty result is confirmed by a
 * full check before anything is removed.
 *
 * `seeThroughPointerEvents` adds the measuring sheet, so an overlay with
 * `pointer-events: none` is seen too. It restyles every element (one full style
 * recalculation each way), so the guard does it on its timer, not on every
 * pointer movement.
 */
export function suspectTenantCss(doc: Document, style: HTMLStyleElement, last: TenantCssVerdict, seeThroughPointerEvents: boolean): Problem[] {
  const remove = seeThroughPointerEvents ? addMeasuringSheet(doc, false) : () => undefined;
  try {
    const on = snapshotAttribution(doc);
    return blame(on, last.off, restyledProperties(markStyleSignature(doc), last.baseline), tenantPaintOverflow(doc, style.sheet));
  } finally {
    remove();
  }
}

/* ─── Keeping watch ────────────────────────────────────────────────────── */

export interface AttributionGuard {
  /** Re-check after a change that can move the mark: route, sidebar, theme, window size. */
  recheck(): void;
  stop(): void;
}

/** How often the mark is looked at when nothing else asked (ms). */
export const ATTRIBUTION_POLL_MS = 2000;

/**
 * Watch one applied tenant stylesheet. `onViolation` is called at most once,
 * with the problems the sheet adds; the caller removes the sheet.
 */
export function startAttributionGuard(
  doc: Document,
  style: HTMLStyleElement,
  onViolation: (problems: Problem[]) => void,
): AttributionGuard {
  const win = doc.defaultView!;
  let stopped = false;
  let last: TenantCssVerdict | null = null;
  let fullTimer: ReturnType<typeof setTimeout> | null = null;
  let quickTimer: ReturnType<typeof setTimeout> | null = null;
  let quickFrame: number | null = null;
  let quickDeep = false;
  let lastQuick = 0;

  const violate = (problems: Problem[]) => {
    if (stopped || problems.length === 0) return;
    stop();
    onViolation(problems);
  };
  const full = () => {
    if (fullTimer) { clearTimeout(fullTimer); fullTimer = null; }
    if (stopped) return;
    if (!style.isConnected) { stop(); return; }
    last = judgeTenantCss(doc, style);
    violate(last.problems);
  };
  // Full checks wait for the page to settle — the sidebar's 200 ms width
  // transition, a route's first render, a resize drag — because the freeze
  // they measure under would otherwise cut a running transition short.
  const scheduleFull = (delay = 250) => {
    if (stopped) return;
    if (fullTimer) clearTimeout(fullTimer);
    fullTimer = setTimeout(full, delay);
  };
  const quick = () => {
    quickFrame = null;
    const deep = quickDeep;
    quickDeep = false;
    if (stopped) return;
    if (!style.isConnected) { stop(); return; }
    if (!last) { full(); return; }
    lastQuick = Date.now();
    if (suspectTenantCss(doc, style, last, deep).length) full();
  };
  /** `deep`: also see through `pointer-events: none` (see suspectTenantCss). */
  const scheduleQuick = (deep = false) => {
    if (stopped) return;
    quickDeep = quickDeep || deep;
    if (quickTimer !== null || quickFrame !== null) return;
    // Throttled; the frame lets a :hover or :focus style apply before it is read.
    const wait = Math.max(0, 150 - (Date.now() - lastQuick));
    quickTimer = setTimeout(() => { quickTimer = null; quickFrame = win.requestAnimationFrame(quick); }, wait);
  };
  const onInteraction = () => scheduleQuick(false);

  const DOC_EVENTS = ["pointerover", "pointerdown", "click", "focusin", "keyup", "change", "transitionend", "animationstart", "animationend", "animationiteration"];
  for (const e of DOC_EVENTS) doc.addEventListener(e, onInteraction, true);
  const onResize = () => scheduleFull();
  win.addEventListener("resize", onResize);
  win.addEventListener("hashchange", onInteraction);
  const onVisible = () => { if (doc.visibilityState === "visible") scheduleFull(0); };
  doc.addEventListener("visibilitychange", onVisible);
  // Dialogs and popovers are portalled into <body>; another stylesheet in
  // <head> can change the cascade. The measuring sheet this guard adds and
  // removes itself is not a change worth a look.
  const ours = (n: Node) => n.nodeType === 1 && (n as Element).hasAttribute("data-exsiem-measure");
  const observer = typeof MutationObserver === "function"
    ? new MutationObserver((records) => {
      if (records.some((r) => [...Array.from(r.addedNodes), ...Array.from(r.removedNodes)].some((n) => !ours(n)))) scheduleQuick(false);
    })
    : null;
  observer?.observe(doc.body, { childList: true });
  observer?.observe(doc.head, { childList: true });
  const poll = setInterval(() => scheduleQuick(true), ATTRIBUTION_POLL_MS);
  // First look at once, and again once fonts and the first data have arrived.
  scheduleFull(0);
  const settle = setTimeout(() => scheduleFull(0), 800);

  function stop() {
    if (stopped) return;
    stopped = true;
    if (fullTimer) clearTimeout(fullTimer);
    if (quickTimer) clearTimeout(quickTimer);
    if (quickFrame !== null) win.cancelAnimationFrame(quickFrame);
    clearTimeout(settle);
    clearInterval(poll);
    for (const e of DOC_EVENTS) doc.removeEventListener(e, onInteraction, true);
    win.removeEventListener("resize", onResize);
    win.removeEventListener("hashchange", onInteraction);
    doc.removeEventListener("visibilitychange", onVisible);
    observer?.disconnect();
  }

  return { recheck: () => scheduleFull(), stop };
}

/** The sentence an admin reads when their custom CSS is dropped. */
export function rejectionSentence(problems: Problem[]): string {
  const why = problems[0]?.message ?? "it hides the mark";
  return `Your custom CSS was not applied because it hides the "${BRAND_POWERED_BY}" mark: ${why}.`;
}
