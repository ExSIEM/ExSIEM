/**
 * Two pieces of the Response page that belong together:
 *
 *   HeldActionCard     — a containment that did not run because its target is
 *                        protected, said so a second person can decide it.
 *   ProtectedAssetsCard — the list those holds come from. Everyone who can see
 *                        the page can read it; an administrator edits it.
 *
 * Laid out for a phone, like the approval card: a hold on the domain controller
 * at 03:00 is decided away from a desk.
 */
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { formatDateTime } from "@/lib/clock";
import { timeAgo } from "@/lib/safeDate";
import { Loader2, Trash2 } from "lucide-react";

export interface HeldItem {
  id: string; verb: "block_ip" | "isolate_host" | "disable_user"; target: string;
  protectedReason: string; actionReason: string | null;
  requestedBy: string | null; requestedByName: string | null;
  executionId: string | null; playbookName: string | null; stepName: string | null;
  status: "pending" | "approved" | "rejected" | "expired";
  decidedBy: string | null; decidedByName: string | null; decidedAt: string | null; decisionNote: string | null;
  outcome: { effected: boolean; via: string; detail: string } | null;
  expiresAt: string; createdAt: string;
  canApprove: boolean; cannotApproveReason: string | null;
}
export interface ProtectedAsset { id: string; kind: "host" | "ip" | "user"; value: string; note: string | null; createdAt: string }

/** What approving will do, in a sentence: the verb and the thing it lands on. */
export const HELD_VERB: Record<HeldItem["verb"], string> = {
  isolate_host: "Isolate the host",
  block_ip: "Block the address",
  disable_user: "Disable the account",
};
const KIND_LABEL: Record<ProtectedAsset["kind"], string> = { host: "Host", ip: "Address or network", user: "Account" };
const KIND_HINT: Record<ProtectedAsset["kind"], string> = {
  host: "dc01 or dc01.corp.example.com",
  ip: "10.20.0.5 or 10.20.0.0/24",
  user: "svc_backup or ceo@example.com",
};

/** Who or what asked for the action — the run, the person, or automation with neither. */
function askedBy(h: HeldItem): string {
  const who = h.requestedByName ?? (h.requestedBy ? "a user" : null);
  if (h.playbookName) return `the playbook “${h.playbookName}”${h.stepName ? `, step “${h.stepName}”` : ""}${who ? `, run by ${who}` : ""}`;
  return who ?? "automation";
}

export function HeldActionCard({ item, busy, onDecide }: {
  item: HeldItem; busy: boolean; onDecide: (id: string, decision: "approve" | "reject") => void;
}) {
  return (
    <div className="rounded-lg border border-red-500/40 bg-card p-4 space-y-3" data-testid={`card-held-${item.id}`}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-base font-semibold text-foreground" data-testid={`text-held-action-${item.id}`}>
          {HELD_VERB[item.verb]} <span className="font-mono break-all">{item.target}</span>
        </h3>
        <span className="text-xs text-red-600 dark:text-red-400">Protected · held {timeAgo(item.createdAt)}</span>
      </div>
      <p className="text-sm text-muted-foreground" data-testid={`text-held-why-${item.id}`}>
        Not run: {item.protectedReason}. Asked for by {askedBy(item)}.
      </p>
      {item.actionReason && <p className="text-sm text-muted-foreground break-words">Reason given: {item.actionReason}</p>}
      <p className="text-xs text-muted-foreground">
        Approving runs this one action, once. The request lapses {formatDateTime(item.expiresAt)}.
      </p>
      {!item.canApprove && item.cannotApproveReason && (
        <p className="text-sm text-muted-foreground" data-testid={`text-held-blocked-${item.id}`}>{item.cannotApproveReason}</p>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Button className="min-h-11" variant="destructive" disabled={busy || !item.canApprove} onClick={() => onDecide(item.id, "approve")} data-testid={`button-held-approve-${item.id}`}>
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : `Approve — ${HELD_VERB[item.verb].toLowerCase()}`}
        </Button>
        <Button className="min-h-11" variant="outline" disabled={busy} onClick={() => onDecide(item.id, "reject")} data-testid={`button-held-reject-${item.id}`}>Do not run</Button>
        {item.executionId && (
          <Link href={`/response/runs/${item.executionId}`} className="px-2 py-2 text-sm text-primary hover:underline" data-testid={`link-held-run-${item.id}`}>Open the run</Link>
        )}
      </div>
    </div>
  );
}

/** How a decided or lapsed hold ended, in one line. */
export function heldOutcomeLine(h: HeldItem): string {
  const by = h.decidedByName ?? (h.decidedBy ? "a user" : null);
  if (h.status === "expired") return "Lapsed with no decision — nothing ran";
  if (h.status === "rejected") return `Not run${by ? ` — decided by ${by}` : ""}`;
  if (h.status === "approved") {
    if (!h.outcome) return `Approved${by ? ` by ${by}` : ""} — starting`;
    return h.outcome.effected ? `Approved${by ? ` by ${by}` : ""} — ran (${h.outcome.detail})` : `Approved${by ? ` by ${by}` : ""}, but it did not take effect: ${h.outcome.detail}`;
  }
  return "Waiting";
}

export function ProtectedAssetsCard({ canEdit }: { canEdit: boolean }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [kind, setKind] = useState<ProtectedAsset["kind"]>("host");
  const [value, setValue] = useState("");
  const [note, setNote] = useState("");
  const { data, isLoading, isError } = useQuery<{ assets: ProtectedAsset[] }>({ queryKey: ["/api/soar/protected-assets"] });

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["/api/soar/protected-assets"] });
    void qc.invalidateQueries({ queryKey: ["/api/soar/response-center"] });
  };
  const fail = (e: unknown) => toast({ title: "That did not go through", description: e instanceof Error ? e.message : String(e), variant: "destructive" });
  const add = useMutation({
    mutationFn: () => apiJson("/api/soar/protected-assets", "POST", { kind, value: value.trim(), note: note.trim() }),
    onSuccess: () => { setValue(""); setNote(""); refresh(); },
    onError: fail,
  });
  const remove = useMutation({
    mutationFn: (id: string) => apiJson(`/api/soar/protected-assets/${id}`, "DELETE"),
    onSuccess: refresh,
    onError: fail,
  });

  const assets = data?.assets ?? [];
  return (
    <Card data-testid="card-protected-assets">
      <CardHeader>
        <CardTitle className="text-base">Protected assets</CardTitle>
        <CardDescription>
          Isolating, blocking or disabling one of these never runs on its own — it is held here until a second person approves it.
          Assets marked critical in the inventory are held the same way.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {isLoading ? <p className="text-muted-foreground">Loading…</p> : isError ? (
          <p className="text-muted-foreground" data-testid="text-protected-unavailable">The list could not be loaded.</p>
        ) : assets.length === 0 ? (
          <p className="text-muted-foreground" data-testid="text-no-protected">Nothing is on the list yet.</p>
        ) : (
          <ul className="divide-y" data-testid="list-protected">
            {assets.map((a) => (
              <li key={a.id} className="flex items-start justify-between gap-3 py-2" data-testid={`row-protected-${a.id}`}>
                <div className="min-w-0">
                  <div><span className="text-xs text-muted-foreground">{KIND_LABEL[a.kind]} · </span><span className="font-mono break-all">{a.value}</span></div>
                  {a.note && <div className="text-xs text-muted-foreground break-words">{a.note}</div>}
                </div>
                {canEdit && (
                  <Button variant="ghost" size="icon" className="shrink-0 min-h-11 min-w-11" aria-label={`Remove ${a.value} from the protected list`}
                    disabled={remove.isPending && remove.variables === a.id} onClick={() => remove.mutate(a.id)} data-testid={`button-remove-protected-${a.id}`}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}

        {canEdit ? (
          <form className="space-y-2 border-t pt-3" onSubmit={(e) => { e.preventDefault(); if (value.trim()) add.mutate(); }}>
            <div className="grid gap-2 sm:grid-cols-3">
              <Select value={kind} onValueChange={(v) => setKind(v as ProtectedAsset["kind"])}>
                <SelectTrigger aria-label="Kind of asset" data-testid="select-protected-kind"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="host">{KIND_LABEL.host}</SelectItem>
                  <SelectItem value="ip">{KIND_LABEL.ip}</SelectItem>
                  <SelectItem value="user">{KIND_LABEL.user}</SelectItem>
                </SelectContent>
              </Select>
              <Input className="sm:col-span-2" value={value} onChange={(e) => setValue(e.target.value)} placeholder={KIND_HINT[kind]} aria-label="Host, address or account" data-testid="input-protected-value" />
            </div>
            <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why it is protected (shown to whoever decides)" aria-label="Why it is protected" maxLength={300} data-testid="input-protected-note" />
            <Button type="submit" className="min-h-11" disabled={add.isPending || !value.trim()} data-testid="button-add-protected">
              {add.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : "Protect it"}
            </Button>
          </form>
        ) : (
          <p className="border-t pt-3 text-xs text-muted-foreground">An administrator can change this list.</p>
        )}
      </CardContent>
    </Card>
  );
}
