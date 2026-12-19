/**
 * "Describe it" — the other way into a form.
 *
 * A sentence goes to POST /api/ai/drafts/<kind>; what comes back is a draft
 * for the page's own form, what its Save would refuse (issues), and anything
 * the person should read first (warnings). "Use this draft" hands it to the
 * page, which fills its form. Nothing is saved from here: the person still
 * reads the form and presses the page's Save.
 */
import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Sparkles, AlertTriangle, CircleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { apiJson } from "@/lib/queryClient";

export type AiDraftKind =
  | "detection_rule" | "suppression_rule" | "sigma_rule" | "threat_rule"
  | "pipeline_rule" | "agent_detection_rule" | "scheduled_report" | "saved_search";

/** Each kind's route, written out so the route checks can see the page really calls a route that exists. */
const DRAFT_ROUTES: Record<AiDraftKind, string> = {
  detection_rule: "/api/ai/drafts/detection_rule",
  suppression_rule: "/api/ai/drafts/suppression_rule",
  sigma_rule: "/api/ai/drafts/sigma_rule",
  threat_rule: "/api/ai/drafts/threat_rule",
  pipeline_rule: "/api/ai/drafts/pipeline_rule",
  agent_detection_rule: "/api/ai/drafts/agent_detection_rule",
  scheduled_report: "/api/ai/drafts/scheduled_report",
  saved_search: "/api/ai/drafts/saved_search",
};

export interface AiDraft { kind: AiDraftKind; draft: Record<string, any>; explanation: string; issues: string[]; warnings: string[] }

export function AiDraftButton({ kind, what, example, onApply, size = "default" }: {
  kind: AiDraftKind;
  /** What is being drafted, as it reads after "Describe the": "detection rule". */
  what: string;
  /** A sentence the person could type, shown as the placeholder. */
  example: string;
  /** Fill the page's form with the draft (and open it). */
  onApply: (draft: Record<string, any>) => void;
  size?: "default" | "sm";
}) {
  const [open, setOpen] = useState(false);
  const [description, setDescription] = useState("");
  const [result, setResult] = useState<AiDraft | null>(null);
  const [error, setError] = useState<string | null>(null);

  const generate = useMutation({
    mutationFn: (text: string) => apiJson(DRAFT_ROUTES[kind], "POST", { description: text }) as Promise<AiDraft>,
    onMutate: () => { setResult(null); setError(null); },
    onSuccess: (data) => setResult(data),
    onError: (e: any) => setError(e?.message || "The draft could not be written. Try again."),
  });

  const close = () => { setOpen(false); setResult(null); setError(null); };
  const tooShort = description.trim().length < 10;

  return (
    <>
      <Button type="button" variant="outline" size={size} onClick={() => setOpen(true)} data-testid={`ai-draft-open-${kind}`}>
        <Sparkles className="mr-2 h-4 w-4" /> Describe it
      </Button>
      <Dialog open={open} onOpenChange={(o) => (o ? setOpen(true) : close())}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>Describe the {what}</DialogTitle>
            <DialogDescription>
              Say what you want in plain words. You get a draft in the form to read and change. Nothing is saved until you save it there.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <Textarea rows={4} value={description} placeholder={example} aria-label={`Describe the ${what}`}
              data-testid={`ai-draft-text-${kind}`} onChange={(e) => setDescription(e.target.value)} />
            {error && <p className="text-sm text-destructive" role="alert" data-testid={`ai-draft-error-${kind}`}>{error}</p>}
            {result && (
              <div className="space-y-2 rounded-md border p-3 text-sm" data-testid={`ai-draft-result-${kind}`}>
                {result.draft?.name ? <p className="font-medium">{String(result.draft.name)}</p> : null}
                {result.explanation ? <p className="text-muted-foreground">{result.explanation}</p> : null}
                {result.issues.length > 0 && (
                  <ul className="space-y-1 text-destructive" data-testid={`ai-draft-issues-${kind}`}>
                    {result.issues.map((i) => (
                      <li key={i} className="flex gap-2"><CircleAlert className="mt-0.5 h-4 w-4 shrink-0" /><span>{i}</span></li>
                    ))}
                  </ul>
                )}
                {result.warnings.length > 0 && (
                  <ul className="space-y-1 text-amber-600 dark:text-amber-400" data-testid={`ai-draft-warnings-${kind}`}>
                    {result.warnings.map((w) => (
                      <li key={w} className="flex gap-2"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" /><span>{w}</span></li>
                    ))}
                  </ul>
                )}
                {result.issues.length > 0 && (
                  <p className="text-xs text-muted-foreground">You can still open the draft. Fix these in the form before you save.</p>
                )}
              </div>
            )}
          </div>
          <DialogFooter className="gap-2">
            <Button type="button" variant="outline" disabled={tooShort || generate.isPending} data-testid={`ai-draft-generate-${kind}`}
              onClick={() => generate.mutate(description.trim())}>
              {generate.isPending ? "Writing…" : result ? "Write it again" : "Write a draft"}
            </Button>
            <Button type="button" disabled={!result} data-testid={`ai-draft-apply-${kind}`}
              onClick={() => { if (result) { onApply(result.draft); close(); } }}>
              Use this draft
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
