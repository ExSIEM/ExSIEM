/**
 * One approval request, said so a person can decide it: what started the run,
 * what approving will do, whether any of it acts on production, when the
 * request lapses — and why this user may or may not approve it.
 *
 * Used on the Response Center (a queue of these) and at the top of a run. It is
 * laid out to work on a phone: an approval is the one SOAR action that happens
 * away from a desk.
 */
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Loader2 } from "lucide-react";
import { formatDateTime } from "@/lib/clock";
import { timeAgo } from "@/lib/safeDate";

export type Surface = "local" | "external_notification" | "external_integration" | "containment";
export interface PlannedStep { id: string; order: number; name: string; actionType: string; surface: Surface }
export interface TriggerSummary {
  source: string; entityType: string | null; entityId: string | null;
  title: string | null; severity: string | null; facts: { label: string; value: string }[];
}
export interface ApprovalItem {
  id: string; playbookId: string; playbookName: string;
  waitingSince: string | null; expiresAt: string | null;
  trigger: TriggerSummary; requestedBy: string | null;
  canApprove: boolean; cannotApproveReason: string | null;
  steps: PlannedStep[]; containmentSteps: number; externalSteps: number; caseId: string | null;
}

/** What a step's reach means, in the words the page uses for it. */
export const SURFACE_LABEL: Record<Surface, string> = {
  containment: "Acts on production",
  external_integration: "Calls another system",
  external_notification: "Sends a notification",
  local: "Inside ExSIEM only",
};

export function triggerSentence(t: TriggerSummary, requestedBy: string | null): string {
  const what = t.title ? `“${t.title}”` : null;
  if (t.entityType === "alert") return what ? `Started by the alert ${what}` : "Started by an alert";
  if (t.entityType === "offense") return what ? `Started by the offense ${what}` : "Started by an offense";
  if (t.source === "manual") return requestedBy ? `Started by ${requestedBy}` : "Started by hand";
  if (t.source === "schedule") return "Started on its schedule";
  return `Started by ${t.source}`;
}

interface Props {
  item: ApprovalItem;
  busy: boolean;
  onDecide: (id: string, status: "approved" | "rejected") => void;
  /** Hide the link to the run when the card is already on that run's page. */
  onRunPage?: boolean;
}

export function ApprovalCard({ item, busy, onDecide, onRunPage = false }: Props) {
  const acts = item.steps.filter((s) => s.surface === "containment");
  return (
    <div className="rounded-lg border border-amber-500/40 bg-card p-4 space-y-3" data-testid={`card-approval-${item.id}`}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-base font-semibold text-foreground" data-testid={`text-approval-playbook-${item.id}`}>{item.playbookName}</h3>
        <span className="text-xs text-amber-600 dark:text-amber-400" data-testid={`text-approval-waiting-${item.id}`}>
          waiting {timeAgo(item.waitingSince)}{item.expiresAt ? ` · lapses ${formatDateTime(item.expiresAt)}` : ""}
        </span>
      </div>
      <p className="text-sm text-muted-foreground" data-testid={`text-approval-trigger-${item.id}`}>
        {triggerSentence(item.trigger, item.requestedBy)}
        {item.trigger.severity ? ` · ${item.trigger.severity}` : ""}
      </p>

      <div className="grid gap-3 text-sm sm:grid-cols-3">
        <div className="space-y-0.5">
          <div className="text-xs text-muted-foreground">What it will do</div>
          <div data-testid={`text-approval-steps-${item.id}`}>
            {item.steps.length === 0 ? "This playbook has no steps." : `${item.steps.length} step${item.steps.length === 1 ? "" : "s"}: ${item.steps.map((s) => s.name).join(" → ")}`}
          </div>
        </div>
        <div className="space-y-0.5">
          <div className="text-xs text-muted-foreground">Acts on production</div>
          <div data-testid={`text-approval-containment-${item.id}`}>
            {acts.length === 0 ? "No — nothing in it changes a host, an account or the network." : acts.map((s) => s.name).join(", ")}
          </div>
        </div>
        <div className="space-y-0.5">
          <div className="text-xs text-muted-foreground">Acting on</div>
          <div data-testid={`text-approval-facts-${item.id}`}>
            {item.trigger.facts.length === 0
              ? "The trigger names no address, user or host."
              : item.trigger.facts.map((f) => <div key={f.label}>{f.label}: <span className="font-mono text-xs">{f.value}</span></div>)}
          </div>
        </div>
      </div>

      {!item.canApprove && (
        <p className="text-sm text-muted-foreground" data-testid={`text-approval-blocked-${item.id}`}>{item.cannotApproveReason}</p>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Button className="min-h-11" disabled={busy || !item.canApprove} onClick={() => onDecide(item.id, "approved")} data-testid={`button-approve-${item.id}`}>
          {busy && <Loader2 className="mr-1 h-4 w-4 animate-spin" />}Approve
        </Button>
        <Button className="min-h-11" variant="outline" disabled={busy} onClick={() => onDecide(item.id, "rejected")} data-testid={`button-deny-${item.id}`}>Deny</Button>
        {!onRunPage && (
          <Link href={`/response/runs/${item.id}`} className="px-2 py-2 text-sm text-primary hover:underline" data-testid={`link-approval-run-${item.id}`}>Open the run</Link>
        )}
        {item.caseId && (
          <Link href={`/cases/${item.caseId}`} className="px-2 py-2 text-sm text-primary hover:underline">Open the case</Link>
        )}
      </div>
    </div>
  );
}
