/** ExSIEM — keeps the README's release banners to a handful and files the rest. */
/**
 * README.md is the front door, and every release puts a banner on it. Nothing
 * ever took one off: at 2.1405.0 the README held 972 banner blocks, 1.7 MB of
 * its 2.1 MB, and "Install on Ubuntu" began on line 6,432 — below the release
 * note for every build since 2.1.0. The product description paragraph sat
 * under all of it.
 *
 * The rule this module enforces: the README carries the "Latest" banner and
 * the few releases before it. Older banners are moved — verbatim, newest
 * first — to docs/RELEASE_HISTORY.md. CHANGELOG.md remains the full record.
 *
 * Read by two callers, so they cannot drift apart:
 *   - tools/release-notes.mjs, on every cut (the overflow moves in the same
 *     atomic write as the new banner);
 *   - tools/archive-readme-banners.mjs, standalone, for a tree that is already
 *     over the limit.
 *
 * Pure: text in, text out. Nothing is rewritten — a moved banner's bytes in the
 * history file are the bytes it had in the README, and `moved + kept` is
 * checked against what was found before anything is returned.
 */

/** Banners the README keeps, the "Latest" one included. */
export const README_BANNERS_KEPT = 5;

/** Where the older ones go. */
export const RELEASE_HISTORY_FILE = "docs/RELEASE_HISTORY.md";

/** The one-line pointer left under the kept banners. Its marker makes the insert idempotent. */
export const HISTORY_POINTER_MARKER = "<!-- release-history-pointer -->";
export const HISTORY_POINTER =
  `${HISTORY_POINTER_MARKER}\n` +
  `Earlier releases: **[docs/RELEASE_HISTORY.md](${RELEASE_HISTORY_FILE})** holds every earlier ` +
  `release banner, most recent first, and **[CHANGELOG.md](CHANGELOG.md)** the full notes.`;

export const HISTORY_HEADER =
  "# ExSIEM release history\n\n" +
  "Every release banner that has left the front page of [README.md](../README.md), in the order " +
  "they stood there (most recent first) and exactly as written. The README keeps the latest release and the few before it; " +
  "[CHANGELOG.md](../CHANGELOG.md) has the full notes for each.\n\n" +
  "Written by `tools/release-notes.mjs`. Never by hand.\n";

// Every spelling a release banner's first line has used on main:
//   > **Latest (2.1405.0)** — …      > **2.1404.0** — …      > **v2.904.0 — …
//   > **(2.1002.0)** …               > **Previous (2.262.0) — …
const BANNER_HEAD = /^> \*\*(?:Latest \(|Previous \(|\(?v?\d+\.\d+\.\d+)/;
const LATEST_HEAD = /^> \*\*Latest \(/;

/**
 * The release banners in a README, in document order. A banner is a blockquote
 * paragraph whose first line names a release; blockquote paragraphs that follow
 * it directly (blank lines only between) and name no release are its
 * continuation.
 *
 * @returns {{ lines: string[], banners: { start: number, end: number, latest: boolean }[] }}
 *          `start`/`end` are line indexes, end exclusive.
 */
export function findBanners(readme) {
  const lines = readme.split("\n");
  const banners = [];
  let open = null; // the banner a following continuation paragraph would extend
  let i = 0;
  while (i < lines.length) {
    if (lines[i].trim() === "") { i++; continue; }
    let j = i;
    let quote = true;
    while (j < lines.length && lines[j].trim() !== "") {
      if (!lines[j].startsWith(">")) quote = false;
      j++;
    }
    if (quote && BANNER_HEAD.test(lines[i])) {
      open = { start: i, end: j, latest: LATEST_HEAD.test(lines[i]) };
      banners.push(open);
    } else if (quote && open) {
      open.end = j;
    } else {
      open = null;
    }
    i = j;
  }
  return { lines, banners };
}

/**
 * Move every banner beyond the kept set out of `readme` and onto the top of
 * `history`.
 *
 * Kept: the "Latest" banner and the `keep - 1` banners after it in document
 * order (with no "Latest" label, the first `keep`). Everything else moves —
 * including a banner sitting ABOVE the latest one, which is how five 2.9xx
 * notes came to be pinned over every release that followed them.
 *
 * @param {string} readme
 * @param {string|null} history  current history file, or null when there is none yet
 * @param {number} [keep]
 * @returns {{ readme: string, history: string, moved: number, kept: number }}
 */
export function archiveReadmeBanners(readme, history, keep = README_BANNERS_KEPT) {
  if (!Number.isInteger(keep) || keep < 1) throw new Error(`keep must be a positive integer, got ${keep}`);
  const { lines, banners } = findBanners(readme);
  const base = history ?? HISTORY_HEADER;
  if (banners.length === 0) return { readme, history: base, moved: 0, kept: 0 };

  const latestAt = banners.findIndex((b) => b.latest);
  const first = latestAt < 0 ? 0 : latestAt;
  const keptSet = new Set(banners.slice(first, first + keep));
  const movedBanners = banners.filter((b) => !keptSet.has(b));
  const lastKept = [...keptSet].reduce((a, b) => (b.end > a.end ? b : a));

  // The pointer goes directly under the last kept banner, once.
  const hasPointer = readme.includes(HISTORY_POINTER_MARKER);
  if (movedBanners.length === 0 && hasPointer) {
    return { readme, history: base, moved: 0, kept: keptSet.size };
  }

  const text = (b) => lines.slice(b.start, b.end).join("\n");
  const drop = new Array(lines.length).fill(false);
  for (const b of movedBanners) for (let k = b.start; k < b.end; k++) drop[k] = true;

  const outLines = [];
  for (let k = 0; k < lines.length; k++) {
    if (drop[k]) continue;
    outLines.push(lines[k]);
    if (k === lastKept.end - 1 && !hasPointer) outLines.push("", ...HISTORY_POINTER.split("\n"));
  }
  let out = outLines.join("\n");

  // A <details> wrapper that held nothing but banners is now an empty box with
  // a summary line. Remove it rather than leave a control that expands to
  // nothing. Only an EMPTY one: a wrapper with any content left is not ours.
  out = out.replace(/^<details>\n<summary>[^\n]*<\/summary>\n\s*<\/details>\n?/gm, "");
  // Removing paragraphs leaves runs of blank lines where they were.
  out = out.replace(/\n{3,}/g, "\n\n");

  // Nothing may be lost or invented: every banner found is in exactly one place.
  const after = findBanners(out).banners.length;
  if (after !== keptSet.size) {
    throw new Error(`README would keep ${after} banners, expected ${keptSet.size} — refusing to write`);
  }
  for (const b of movedBanners) {
    if (out.includes(text(b))) throw new Error(`a moved banner is still in the README (line ${b.start + 1}) — refusing to write`);
  }

  let newHistory = base;
  if (movedBanners.length > 0) {
    const block = movedBanners.map(text).join("\n\n");
    // Newest first: this cut's overflow goes above everything already filed.
    const at = base.search(/^> /m);
    newHistory = at < 0
      ? base.replace(/\n*$/, "\n\n") + block + "\n"
      : base.slice(0, at) + block + "\n\n" + base.slice(at);
    for (const b of movedBanners) {
      if (!newHistory.includes(text(b))) throw new Error(`a moved banner did not reach the history file (line ${b.start + 1})`);
    }
  }
  return { readme: out, history: newHistory, moved: movedBanners.length, kept: keptSet.size };
}
