/**
 * Remove comments from TypeScript source before asserting against it.
 *
 * WHY A SOURCE ASSERTION NEEDS THIS. A gate that scans raw text cannot tell
 * code from a sentence describing code, and this repository has shipped both
 * halves of that mistake:
 *
 *   • tests/gamification-score-lost-update.test.ts asserted that the award path
 *     re-reads its row `.for("update")`. Deleting the real call left the gate
 *     GREEN, because the explanatory comment four lines above it says
 *     `.for("update")` too. The gate was pinning its own documentation.
 *   • tests/gamification-credits-real-work.test.ts (first draft) counted a
 *     commented-out `creditAnalystAction(...)` as a wired call site.
 *
 * WHY IT DELEGATES RATHER THAN IMPLEMENTS. The first version of this file had
 * its own small stripper, and it mis-lexed regex literals exactly the way
 * tools/comment-only-assertions.mjs records its own first draft doing: in
 * `/^https?:\/\//` the escaped pair reads as the start of a line comment, so
 * everything after it on that line was deleted. That can only ever DELETE
 * text, so it cannot manufacture a green — but it can silently swallow the
 * real call a gate is looking for and turn it red for no reason.
 *
 * tools/strip-comments.mjs already solves this properly (regex literals,
 * template strings, and block comments that leave their newlines behind so
 * line numbers still line up), and its correctness is proved in
 * tools/comment-only-assertions.mjs by transpiling each file before and after
 * and requiring byte-identical output. One implementation, one proof.
 */
// @ts-expect-error — plain .mjs with no type declarations; `strip` takes and returns a string.
import { strip } from "../tools/strip-comments.mjs";

export function stripComments(src: string): string {
  return strip(src) as string;
}

/**
 * Comments are stripped from SOURCE; Markdown and other prose come back as they
 * are. The stripper lexes JavaScript, so in a README it reads every apostrophe
 * as a quote and every `tests/*.ts` as the start of a block comment. On
 * 2026-11-08 one added "destination's" flipped its string state for the rest
 * of a 2 MB README and the next block-comment opener and closer swallowed 116,000 characters,
 * with them the sentences two README checks look for — red for a reason that
 * had nothing to do with either. A README claim is read as written.
 */
export function stripCommentsUnlessProse(path: string, src: string): string {
  return /\.(md|markdown|mdx|txt)$/i.test(path) ? src : stripComments(src);
}
