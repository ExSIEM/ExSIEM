/**
 * The Comments thread every analyst page shows for the object it is about —
 * offense, case, alert. One label, one composer, one shape: notes are the same
 * as comments (beta report), and the pages used to call the same thing "Add
 * Note", "Add Comment" and "History". The rows come from
 * client/src/lib/commentThread.ts, oldest first; the composer sits under the
 * newest, so a comment just posted appears directly above the box it was
 * typed in.
 */
import { useState } from "react";
import { Loader2, MessageSquare } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { formatDateTime } from "@/lib/clock";
import { cn } from "@/lib/utils";
import type { ThreadComment } from "@/lib/commentThread";

/**
 * The newest this many render at once; older ones are a click away, never
 * dropped. The list does not scroll inside itself: a thread reads oldest
 * first, so an inner scrollbox would open on the OLDEST entries and hide the
 * one just posted below its fold.
 */
export const COMMENTS_SHOWN = 20;

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean).slice(0, 2);
  return parts.map((w) => w[0]?.toUpperCase() ?? "").join("") || "?";
}

export function CommentThread({
  comments,
  onAdd,
  isPosting,
  isLoading = false,
  titleClassName,
}: {
  /** Oldest first. */
  comments: readonly ThreadComment[];
  /** Posts one comment; resolves when it is stored. A rejection keeps the draft (the caller says why). */
  onAdd: (content: string) => Promise<unknown>;
  isPosting: boolean;
  isLoading?: boolean;
  titleClassName?: string;
}) {
  const [draft, setDraft] = useState("");
  const [shown, setShown] = useState(COMMENTS_SHOWN);
  const earlier = Math.max(0, comments.length - shown);
  const visible = comments.slice(earlier);

  const submit = async () => {
    const text = draft.trim();
    if (!text || isPosting) return;
    try {
      await onAdd(text);
      setDraft("");
    } catch {
      // The caller's mutation reports the failure; the words stay in the box.
    }
  };

  return (
    <section className="space-y-3" aria-label="Comments" data-testid="comment-thread">
      <h3 className={cn("flex items-center gap-2 text-base font-semibold", titleClassName)}>
        <MessageSquare className="h-4 w-4" />
        Comments
        <span className="text-xs font-normal text-muted-foreground" data-testid="comment-count">{comments.length}</span>
      </h3>

      {earlier > 0 && (
        <Button
          variant="ghost"
          size="sm"
          className="w-full text-xs"
          onClick={() => setShown((n) => n + COMMENTS_SHOWN * 2)}
          data-testid="button-earlier-comments"
        >
          Show {earlier} earlier {earlier === 1 ? "comment" : "comments"}
        </Button>
      )}

      {comments.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="comment-thread-empty">
          {isLoading ? "Loading…" : "No comments yet."}
        </p>
      ) : (
        <ol className="space-y-3">
          {visible.map((c) => (
            <li key={c.id} className="flex gap-3" data-testid="comment">
              <div
                className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-semibold text-foreground"
                aria-hidden="true"
              >
                {initials(c.author)}
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-medium" data-testid="comment-author">{c.author}</span>
                  <time className="ml-auto shrink-0 text-xs text-muted-foreground" dateTime={c.createdAt} data-testid="comment-time">
                    {formatDateTime(c.createdAt)}
                  </time>
                </div>
                {c.title && <p className="mt-0.5 text-xs font-semibold" data-testid="comment-title">{c.title}</p>}
                <p className="mt-0.5 whitespace-pre-wrap break-words text-sm" data-testid="comment-content">{c.content}</p>
              </div>
            </li>
          ))}
        </ol>
      )}

      <div className="space-y-2">
        <Textarea
          placeholder="Add a comment…"
          aria-label="Add a comment"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
              e.preventDefault();
              void submit();
            }
          }}
          rows={3}
          data-testid="input-comment"
        />
        <div className="flex justify-end">
          <Button size="sm" disabled={!draft.trim() || isPosting} onClick={() => void submit()} data-testid="button-post-comment">
            {isPosting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Comment
          </Button>
        </div>
      </div>
    </section>
  );
}
