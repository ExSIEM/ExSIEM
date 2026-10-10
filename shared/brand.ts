/**
 * Product and vendor identity — the one place either name is written.
 *
 * These are two different things and the distinction is load-bearing:
 *
 *   - PRODUCT ("ExSIEM") names the software. It is what an operator sees in the
 *     UI, the PWA title, the TOTP issuer, the agent service name.
 *   - VENDOR ("Stump Industries, LLC") names the company that publishes it. It
 *     is what belongs in a copyright notice, and in the fields that interchange
 *     formats define as "the organisation that makes the product": CEF's Device
 *     Vendor, LEEF's Vendor, OCSF's `metadata.product.vendor_name`.
 *
 * Those vendor fields previously carried the PRODUCT name, so ExSIEM identified
 * itself downstream as its own vendor, and the company appeared nowhere outside
 * LICENSE. Both names now come from here, so neither can drift and neither can
 * be substituted for the other by accident.
 *
 * Deliberately dependency-free and in shared/: the client bundle, the server,
 * and the tests all read the same constants.
 */

/** The software. Shown to operators; used in interchange "product" fields. */
export const BRAND_PRODUCT = "ExSIEM";

/** The company that publishes it. Used in copyright and interchange "vendor" fields. */
export const BRAND_VENDOR = "Stump Industries, LLC";

/** Without the entity suffix, for prose where "LLC" reads as noise. */
export const BRAND_VENDOR_SHORT = "Stump Industries";

/**
 * The copyright range. Pinned to LICENSE rather than to the wall clock: a
 * copyright notice states when the work was published, so it must not silently
 * advance on New Year's Day in one place and not another. A regression
 * invariant asserts BRAND_COPYRIGHT_NOTICE appears verbatim in LICENSE, so
 * extending the range means editing both — which is the point.
 *
 * SINCE was 2024 while LICENSE said 2019. `ea492b85` changed LICENSE from
 * 2024-2026 to 2019-2026, and 2.1376.0 then aligned README.md, LICENSING.md,
 * ULA.md and client/index.html with it — four of the FIVE surfaces. This one,
 * which the UI chrome actually renders from (brandCopyright → BrandFooter), was
 * the one left behind, so every page footer understated the copyright term by
 * five years while the LICENSE beside it said otherwise. The surfaces are
 * enumerated in tests/security-regression.test.ts now, this one among them, and
 * tests/brand-identity.test.ts reads the range OUT of LICENSE rather than
 * comparing two pinned copies.
 */
export const BRAND_COPYRIGHT_SINCE = 2019;
export const BRAND_COPYRIGHT_UNTIL = 2026;

/** Byte-for-byte the notice line in LICENSE. */
export const BRAND_COPYRIGHT_NOTICE =
  `Copyright (C) ${BRAND_COPYRIGHT_SINCE}-${BRAND_COPYRIGHT_UNTIL} ${BRAND_VENDOR}`;

/**
 * "© 2019–2026 Stump Industries, LLC", for UI chrome.
 *
 * Takes an optional end year so a footer can show a live year without letting
 * the range run backwards or start before first publication.
 */
export function brandCopyright(year: number = BRAND_COPYRIGHT_UNTIL): string {
  const end = Math.max(Math.trunc(year) || BRAND_COPYRIGHT_UNTIL, BRAND_COPYRIGHT_SINCE);
  const range = end > BRAND_COPYRIGHT_SINCE ? `${BRAND_COPYRIGHT_SINCE}–${end}` : String(BRAND_COPYRIGHT_SINCE);
  return `© ${range} ${BRAND_VENDOR}`;
}

/** "ExSIEM — a Stump Industries, LLC product". For footers and about screens. */
export const BRAND_ATTRIBUTION = `${BRAND_PRODUCT} — a ${BRAND_VENDOR} product`;

/**
 * The house tag. Sprinkled through the source headers and the release notes for
 * the fun of it.
 *
 * It must NEVER reach two places, and a test enforces both:
 *   1. Machine-read wire fields — the CEF/LEEF header, OCSF `metadata`, the
 *      webhook/HEC payloads. Those are parsed by a customer's SIEM, and a
 *      winking hashtag in a vendor field is someone else's parse error.
 *   2. Legal text — LICENSE and the Free Software Notice a user is asked to
 *      accept. A copyright notice is not the place for a joke.
 */
export const BRAND_HASHTAG = "#StumpIndustriesLLC;)";

/** The licence the whole repository ships under. Matches package.json + LICENSE. */
export const BRAND_LICENSE = "GPL-2.0-only";
