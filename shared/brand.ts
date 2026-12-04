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
 * The copyright range. Pinned to LICENSING.md rather than to the wall clock: a
 * copyright notice states when the work was published, so it must not silently
 * advance on New Year's Day in one place and not another. A regression
 * invariant asserts BRAND_COPYRIGHT_NOTICE appears verbatim in LICENSING.md
 * (LICENSE carried it until the AGPLv3 relicensing; it is now the verbatim
 * licence text alone), so extending the range means editing both — which is
 * the point.
 *
 * SINCE was 2024 while LICENSE said 2019. `ea492b85` changed LICENSE from
 * 2024-2026 to 2019-2026, and 2.1376.0 then aligned README.md, LICENSING.md,
 * ULA.md and client/index.html with it — four of the FIVE surfaces. This one,
 * which the UI chrome actually renders from (brandCopyright → BrandFooter), was
 * the one left behind, so every page footer understated the copyright term by
 * five years while the LICENSE beside it said otherwise. The surfaces are
 * enumerated in tests/security-regression.test.ts now, this one among them, and
 * tests/brand-identity.test.ts reads the range OUT of LICENSING.md rather than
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
 * "Powered by ExSIEM" — the mark every signed-in page carries in its sidebar.
 *
 * A tenant can rebrand the shell (its own logo, name and colours in the sidebar
 * header, plus custom CSS), and that rebrand used to remove every ExSIEM mark:
 * the tenant logo REPLACED the only one, and custom CSS could hide anything
 * else. Co-branding is the product decision — the tenant's identity in the
 * header, this mark beside it, always. The mark is rendered unconditionally
 * (client/src/components/PoweredByExsiem.tsx) and tenant CSS that hides or
 * covers it is dropped at runtime (client/src/lib/attributionGuard.ts).
 */
export const BRAND_POWERED_BY = `Powered by ${BRAND_PRODUCT}`;

/**
 * The mark's DOM hooks, named once. The element carries the id (and the same
 * value as its data-testid) and the data attribute; the guard finds it by the
 * attribute. server/brandingCss.ts refuses to SAVE custom CSS that names any of
 * them — a cheap first layer only, because CSS reaches an element by structure
 * just as well as by name. The runtime guard is the enforcement.
 */
export const BRAND_ATTRIBUTION_ID = "exsiem-attribution";
export const BRAND_ATTRIBUTION_ATTR = "data-exsiem-attribution";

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

/**
 * The licence the whole repository ships under (SPDX). Matches package.json and
 * LICENSE (the verbatim AGPLv3 text). The one exception, the eBPF kernel program
 * under agent-addons/ebpf-linux/bpf/, is GPL-2.0 — see LICENSING.md.
 */
export const BRAND_LICENSE = "AGPL-3.0-only";

/**
 * The canonical GitHub repository — owner and name, in ONE place, for the same
 * reason the product and vendor names are.
 *
 * The repository moved from the `Arkus626` user to the `ExSIEM` organisation.
 * `install.sh` was updated; nothing else was. Twenty-one other places kept the
 * old owner, and they were not all cosmetic:
 *
 *   - `server/updateService.ts` asked the releases API for
 *     `repos/Arkus626/ExSIEM-fixed/releases/latest`. GitHub serves a redirect
 *     for a moved repository, so this kept working — until the day the old
 *     owner creates a repository of that name again, at which point the
 *     redirect resolves to THAT repository and the update check reads a
 *     stranger's releases and tells the operator a version is available.
 *   - `tools/fetch-agent-msi.sh` defaulted `EXSIEM_RELEASE_REPO` to the same
 *     stale slug, and what it downloads from there is a Windows installer.
 *   - The Support and License pages linked operators to issues and a wiki
 *     under an owner that no longer holds the project. (They now link to the
 *     support site instead — see BRAND_SUPPORT_URL at the end of this file.)
 *   - `GETTING_STARTED.md` told you to clone from the new owner while `README.md`
 *     told you to curl from the old one. Two install guides, two answers.
 *
 * Everything that can import this does. The places that cannot — install.sh,
 * which runs before any clone exists, package.json, the Helm chart, .env.example
 * and the docs — are held to it by tests/one-repository-slug.test.ts, which
 * reads the value from here and refuses the old owner anywhere in the tree.
 */
export const BRAND_REPO_OWNER = "ExSIEM";
export const BRAND_REPO_NAME = "ExSIEM";

/** "ExSIEM/ExSIEM" — the `owner/repo` form the GitHub API and gh use. */
export const BRAND_REPO_SLUG = `${BRAND_REPO_OWNER}/${BRAND_REPO_NAME}`;

/** The repository's web home. */
export const BRAND_REPO_URL = `https://github.com/${BRAND_REPO_SLUG}`;

/** Its REST API root, so no caller writes `api.github.com` itself. */
export const BRAND_REPO_API = `https://api.github.com/repos/${BRAND_REPO_SLUG}`;

/**
 * The PUBLIC release repository: release FILES only, never source.
 *
 * ExSIEM's source repository (BRAND_REPO_SLUG) was private during the beta, when
 * its release assets, its releases API and raw.githubusercontent.com all
 * answered an unauthenticated server 404. It is public now, and a server still
 * downloads nothing from its releases or API. What a server DOES download from GitHub — the signed
 * Windows MSI, the signed kernel-telemetry add-ons, and `latest.json`, the
 * version the Update Center compares against — is published here instead, by
 * .github/workflows/publish-public-release.yml, copying only the allow-listed
 * files the private release already carries. No source is ever published.
 *
 * tools/fetch-agent-msi.sh reads these two lines with sed (it runs before any
 * build), so keep each a plain string literal on one line.
 */
export const BRAND_RELEASE_REPO_OWNER = "Arkus626";
export const BRAND_RELEASE_REPO_NAME = "EXSIEM-Agents";
export const BRAND_RELEASE_REPO_SLUG = `${BRAND_RELEASE_REPO_OWNER}/${BRAND_RELEASE_REPO_NAME}`;
export const BRAND_RELEASE_REPO_URL = `https://github.com/${BRAND_RELEASE_REPO_SLUG}`;

/**
 * May a server download from the public release repository at all?
 *
 * TRUE: it holds only release files, and a release that has not been
 * published there yet reads as "not published yet", not as a fault. The
 * source repository's releases and API are never downloaded from, whatever this
 * says — tests/downloads-come-from-the-release-repository.test.ts holds that.
 * An operator can switch it off for one server (air-gapped, or a policy) with
 * EXSIEM_RELEASE_DOWNLOADS=off (server/lib/releaseDownloads.ts). Keep it a
 * bare `true`/`false` literal on one line: tools/fetch-agent-msi.sh reads it
 * with sed.
 */
export const BRAND_RELEASE_DOWNLOADS = true;

/**
 * The repository's issue tracker — package metadata (package.json `bugs`) for
 * people who open the repository. NEVER a link in the product: during the
 * private beta the repository was private, so to a tester this, and the wiki
 * beside it that used to be here, were a 404 — the Support Access page's
 * "Documentation & setup guide" link was exactly that. Help, documentation and
 * "report an issue" links use BRAND_SUPPORT_URL;
 * tests/help-links-reach-the-support-site.test.ts fails any user-facing link
 * into the source repository.
 */
export const BRAND_REPO_ISSUES = `${BRAND_REPO_URL}/issues`;

/** The ExSIEM support site, where in-product help, documentation and "report an issue" links go ("" = none: those links are not shown). */
export const BRAND_SUPPORT_URL: string = "https://exsiem.com/support";
