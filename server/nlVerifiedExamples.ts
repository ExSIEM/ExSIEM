/**
 * The verified examples (nlVerifiedExamples.generated.ts) closest to a
 * question, for the model's prompt: plain-English searches whose ExQL was
 * checked to read them right — the 224-phrasing benchmark and the keyword
 * round run against real events. Every tenant gets them, with no history of
 * its own (its learned searches are shown too, and first).
 */
import { VERIFIED_EXAMPLES } from "./nlVerifiedExamples.generated";

const STOP = new Set(["the", "and", "for", "with", "from", "show", "give", "list", "find", "all", "last", "what", "which", "that", "this", "any", "events", "logs", "search", "me"]);
const words = (s: string): string[] => Array.from(new Set((s.toLowerCase().match(/[a-z0-9_.:\\/-]{3,}/g) ?? []).filter((w) => !STOP.has(w))));
const INDEX = VERIFIED_EXAMPLES.map((e) => ({ ...e, words: new Set(words(e.q)) }));

/** Up to `k` examples sharing the most words with the question; none when nothing is shared. */
export function closestVerifiedExamples(question: string, k = 5): Array<{ q: string; exql: string }> {
  const ws = words(question);
  if (!ws.length) return [];
  return INDEX
    .map((e) => ({ e, score: ws.filter((w) => e.words.has(w)).length }))
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score || a.e.q.length - b.e.q.length)
    .slice(0, k)
    .map(({ e }) => ({ q: e.q, exql: e.exql }));
}
