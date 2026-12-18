import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { Sparkles, AlertTriangle, Loader2, Save } from "lucide-react";
import { describeSchedule } from "@shared/playbookSchedule";

// AI SOAR playbook generation dialog — shared between the SOAR Playbooks page
// and the offense investigation page (where offenseId seeds the generation
// with the live incident's details). The model is whichever one the tenant
// assigned to the Rule Generation task on the AI Task Assignments page; the
// server validates output against the engine's real action catalog, forces
// approval on containment actions, and drafts always save DISABLED.

export interface AiDraft {
  saved: boolean;
  playbookId?: string;
  playbook: {
    name: string; description: string; category: string; triggerType: string;
    triggerConditions: Record<string, any> | null; priority: number;
    requiresApproval: boolean; cooldownMinutes: number; tags: string[];
  };
  steps: Array<{ name: string; description?: string; actionType: string; actionConfig: Record<string, any>; onSuccess: string; onFailure: string; stepOrder: number }>;
  explanation: string;
  warnings: string[];
  modelUsed?: string;
  /**
   * The server's verdict on the draft (soarPlaybookGenerator.validateDraft):
   * a draft with blocking errors must not be saved as if it were fine. The
   * dialog used to read neither field, so an invalid draft was shown and
   * saved like any other (2026-10-09).
   */
  isValid?: boolean;
  blockingErrors?: string[];
  /** The safety boundary the draft was generated under; saved with it. */
  executionPolicy?: { allowExternalActions?: boolean; allowNotifications?: boolean; allowContainmentActions?: boolean } | null;
}

const CATEGORIES = [
  { value: "incident_response", label: "Incident Response" },
  { value: "threat_containment", label: "Threat Containment" },
  { value: "investigation", label: "Investigation" },
  { value: "remediation", label: "Remediation" },
  { value: "notification", label: "Notification" },
];

const humanize = (v: string) => v.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());

export function AiPlaybookGenerateDialog({
  offenseId,
  offenseTitle,
  buttonLabel = "Generate with AI",
  buttonVariant = "outline",
  buttonSize = "default",
}: {
  offenseId?: string;
  offenseTitle?: string;
  buttonLabel?: string;
  buttonVariant?: "outline" | "default" | "ghost" | "secondary";
  buttonSize?: "default" | "sm";
}) {
  const [open, setOpen] = useState(false);
  const [description, setDescription] = useState(
    offenseTitle ? `Build an automated response for incidents like: ${offenseTitle}` : "",
  );
  const [category, setCategory] = useState(offenseId ? "threat_containment" : "incident_response");
  const [draft, setDraft] = useState<AiDraft | null>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const generateMutation = useMutation({
    mutationFn: (body: { description: string; category: string; offenseId?: string }) =>
      apiJson<AiDraft>("/api/soar/playbooks/ai-generate", "POST", body),
    onSuccess: (data) => setDraft(data),
    onError: (e: any) => toast({
      title: "Generation failed",
      description: e?.message || "Check that a model is assigned to Rule Generation on the AI Task Assignments page.",
      variant: "destructive",
    }),
  });

  // Persist the EXACT previewed draft through the normal create route (saving
  // via ai-generate save:true would re-run inference and could store a
  // different playbook than the one on screen).
  const saveDraftMutation = useMutation({
    // executionPolicy rides along: the create route stores it now, so the
    // boundary the draft was generated under is the one re-checked on every run.
    mutationFn: (d: AiDraft) =>
      apiJson("/api/soar/playbooks", "POST", { ...d.playbook, isEnabled: false, steps: d.steps, ...(d.executionPolicy ? { executionPolicy: d.executionPolicy } : {}) }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
      toast({
        title: "Draft playbook saved (disabled)",
        description: offenseId
          ? "Find it on the SOAR Playbooks page — review, fill in any endpoints, then enable it."
          : "Review the steps, fill in any endpoints, then enable it.",
      });
      setOpen(false);
      setDraft(null);
    },
    onError: (e: any) => toast({ title: "Save failed", description: e?.message || "Operation failed", variant: "destructive" }),
  });

  const busy = generateMutation.isPending || saveDraftMutation.isPending;

  return (
    <Dialog open={open} onOpenChange={(v) => { setOpen(v); if (!v) setDraft(null); }}>
      <DialogTrigger asChild>
        <Button variant={buttonVariant} size={buttonSize} data-testid="btn-ai-generate-playbook">
          <Sparkles className="h-4 w-4 mr-2" />
          {buttonLabel}
        </Button>
      </DialogTrigger>
      <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Sparkles className="h-5 w-5" />
            Generate Playbook with AI
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-4 mt-2">
          {offenseId && (
            <p className="text-xs text-muted-foreground border rounded-md px-3 py-2 bg-muted/30">
              Seeded from this offense — the model receives its title, severity, category, and details.
            </p>
          )}
          <div className="space-y-2">
            <Label>Describe the response you want to automate</Label>
            <Textarea
              rows={4}
              placeholder="e.g., When a critical brute-force offense fires, check the source IP against threat intel; if it's a known-bad indicator, block it and disable the targeted account, then open a ticket and notify the SOC channel."
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              Uses the model assigned to <span className="font-medium">Rule Generation</span> on the AI Task Assignments page.
              Drafts save disabled; containment steps automatically require approval.
            </p>
          </div>
          <div className="space-y-2 max-w-xs">
            <Label>Category</Label>
            <Select value={category} onValueChange={setCategory}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                {CATEGORIES.map((cat) => (
                  <SelectItem key={cat.value} value={cat.value}>{cat.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button
            onClick={() => generateMutation.mutate({ description, category, ...(offenseId ? { offenseId } : {}) })}
            disabled={description.trim().length < 10 || busy}
          >
            {busy && !draft ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Sparkles className="h-4 w-4 mr-2" />}
            {draft ? "Regenerate" : "Generate Draft"}
          </Button>

          {draft && (
            <div className="border rounded-lg p-4 space-y-3 bg-muted/30">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="font-semibold">{draft.playbook.name}</p>
                  <p className="text-sm text-muted-foreground">{draft.playbook.description}</p>
                </div>
                <div className="flex flex-col items-end gap-1 shrink-0">
                  <Badge variant="outline">{humanize(draft.playbook.triggerType)}</Badge>
                  {draft.playbook.triggerType === "scheduled" && (
                    <span className="text-xs text-muted-foreground" data-testid="ai-draft-schedule">
                      {describeSchedule(draft.playbook.triggerConditions?.schedule, draft.playbook.triggerConditions?.timezone)}
                    </span>
                  )}
                  {draft.playbook.requiresApproval && (
                    <Badge variant="outline" className="border-amber-500 text-amber-600 dark:text-amber-400">Approval required</Badge>
                  )}
                </div>
              </div>

              {draft.isValid === false && (draft.blockingErrors?.length ?? 0) > 0 && (
                <div className="text-xs rounded border border-red-300 bg-red-50 px-3 py-2 text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200" data-testid="ai-draft-blocking-errors">
                  <div className="font-medium mb-1">This draft cannot run as generated — fix these before saving, or regenerate:</div>
                  <ul className="list-disc list-inside space-y-0.5">
                    {draft.blockingErrors!.map((e, i) => <li key={i}>{e}</li>)}
                  </ul>
                </div>
              )}
              {draft.warnings.length > 0 && (
                <div className="text-xs space-y-1">
                  {draft.warnings.map((w, i) => (
                    <p key={i} className="flex items-start gap-1 text-amber-600 dark:text-amber-400">
                      <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" /> {w}
                    </p>
                  ))}
                </div>
              )}

              <div className="space-y-2">
                {draft.steps.map((s) => (
                  <div key={s.stepOrder} className="flex items-start gap-3 text-sm border rounded-md px-3 py-2 bg-background">
                    <span className="font-mono text-xs text-muted-foreground mt-0.5">{s.stepOrder}</span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-medium">{s.name}</span>
                        <Badge variant="secondary" className="text-xs">{humanize(s.actionType)}</Badge>
                      </div>
                      {s.description && <p className="text-xs text-muted-foreground">{s.description}</p>}
                      {Object.keys(s.actionConfig || {}).length > 0 && (
                        <code className="text-[11px] text-muted-foreground block truncate" title={JSON.stringify(s.actionConfig)}>
                          {JSON.stringify(s.actionConfig)}
                        </code>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {draft.explanation && (
                <p className="text-xs text-muted-foreground border-t pt-2">{draft.explanation}</p>
              )}
              {draft.modelUsed && (
                <p className="text-[11px] text-muted-foreground">Generated by {draft.modelUsed}</p>
              )}

              <Button className="w-full" onClick={() => saveDraftMutation.mutate(draft)} disabled={busy || draft.isValid === false} data-testid="ai-draft-save">
                {saveDraftMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Save className="h-4 w-4 mr-2" />}
                {draft.isValid === false ? "Draft has blocking errors — regenerate" : "Save as Draft (disabled until you enable it)"}
              </Button>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
