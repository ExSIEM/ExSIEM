import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { ContainmentImpactPreview } from "@/components/response/ContainmentImpactPreview";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Shield,
  Server,
  UserX,
  CheckCircle,
  XCircle,
  Loader2,
  Zap,
} from "lucide-react";

interface SoarActionsPanelProps {
  alertId?: string;
  offenseId?: string;
  /** On a case page: the route writes the outcome onto that case's timeline. */
  caseId?: string;
  sourceIp?: string | null;
  /** Still passed by the pages; it seeded Create Ticket's target, and no verb left here takes a title. */
  alertTitle?: string;
}

interface SoarAction {
  id: string;
  actionType: string;
  target: string;
  playbookName: string | null;
  status: string;
  result: string | null;
  executedBy: string | null;
  createdAt: string;
  completedAt: string | null;
}

interface ExecuteResponse {
  id: string;
  status: string;
  result: string;
  completedAt: string;
}

/**
 * Only the verbs POST /api/soar/execute can carry out: it dispatches these
 * three through dispatchContainment (endpoint agent → EDR/identity connector
 * → perimeter firewall). The panel also offered Create Ticket and Quarantine
 * File, which that route fails closed on in every deployment — it reads no
 * ITSM connector and no file-quarantine effector — so both buttons could only
 * ever answer "failed". A Jira/ServiceNow ticket is raised from a case's
 * Ticket card; a file is quarantined from an agent's response actions.
 * tests/quick-actions-work.test.ts reads the route's dispatch list, so a verb
 * it cannot carry out cannot come back here.
 */
export const SOAR_QUICK_ACTIONS = [
  {
    id: "block_ip",
    name: "Block IP",
    icon: Shield,
    color: "text-red-400",
    bgColor: "hover:bg-red-900/20 border-red-800/30",
    description: "Add IP to firewall block list",
    placeholder: "e.g. 192.168.1.1",
  },
  {
    id: "isolate_host",
    name: "Isolate Host",
    icon: Server,
    color: "text-orange-400",
    bgColor: "hover:bg-orange-900/20 border-orange-800/30",
    description: "Isolate endpoint from network",
    placeholder: "e.g. web-01 or 10.0.0.5",
  },
  {
    id: "disable_user",
    name: "Disable User",
    icon: UserX,
    color: "text-purple-400",
    bgColor: "hover:bg-purple-900/20 border-purple-800/30",
    description: "Lock user account immediately",
    placeholder: "e.g. username",
  },
] as const;

/**
 * What the panel says when the route did not report success. The route
 * answers a dispatch nothing could carry out with 502 and its own account of
 * why ("NOT CONTAINED — no live agent covers …; firewall: no network-firewall
 * connector configured …"); the panel used to replace every such answer with
 * "Action failed. Please try again." — advice to retry something that cannot
 * succeed until an effector exists, and no word of which one.
 */
export function soarFailureText(err: unknown): string {
  const m = String((err as { message?: unknown } | null)?.message ?? "").trim();
  return m || "The action was not carried out, and the server gave no reason.";
}

export function SoarActionsPanel({ alertId, offenseId, caseId, sourceIp }: SoarActionsPanelProps) {
  const queryClient = useQueryClient();
  const [pendingAction, setPendingAction] = useState<(typeof SOAR_QUICK_ACTIONS)[number] | null>(null);
  const [targetValue, setTargetValue] = useState("");
  const [lastResult, setLastResult] = useState<{ actionName: string; result: string; status: string } | null>(null);

  const actionsQueryKey = [`/api/soar/actions`, alertId, offenseId];
  const { data: recentActions = [] } = useQuery<SoarAction[]>({
    queryKey: actionsQueryKey,
    queryFn: () => {
      const params = new URLSearchParams({ limit: "3" });
      if (alertId) params.set("alertId", alertId);
      if (offenseId) params.set("offenseId", offenseId);
      return apiJson<SoarAction[]>(`/api/soar/actions?${params.toString()}`);
    },
    enabled: !!(alertId || offenseId),
    staleTime: 10_000,
  });

  // Every answer — carried out or not — wrote a soar_actions row (and, with a
  // caseId, a row on the case's timeline), so both outcomes refresh both.
  const refreshAfterExecute = () => {
    void queryClient.invalidateQueries({ queryKey: actionsQueryKey });
    if (caseId) void queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
  };

  const executeMutation = useMutation({
    mutationFn: (body: { actionType: string; target: string; alertId?: string; offenseId?: string; caseId?: string; playbookName: string }) =>
      apiJson<ExecuteResponse>("/api/soar/execute", "POST", body),
    onSuccess: (data, vars) => {
      setLastResult({ actionName: vars.playbookName, result: data.result, status: data.status });
      refreshAfterExecute();
      setPendingAction(null);
    },
    onError: (err, vars) => {
      setLastResult({ actionName: vars.playbookName, result: soarFailureText(err), status: "failed" });
      refreshAfterExecute();
      setPendingAction(null);
    },
  });

  const handleActionClick = (action: (typeof SOAR_QUICK_ACTIONS)[number]) => {
    // Block IP and Isolate Host both start from the source address; the
    // account to disable is never guessed.
    setTargetValue(action.id === "disable_user" ? "" : sourceIp || "");
    setPendingAction(action);
    setLastResult(null);
  };

  const handleConfirm = () => {
    if (!pendingAction || !targetValue.trim()) return;
    executeMutation.mutate({
      actionType: pendingAction.id,
      target: targetValue.trim(),
      alertId,
      offenseId,
      caseId,
      playbookName: pendingAction.name,
    });
  };

  const handleDialogClose = (open: boolean) => {
    if (!open && !executeMutation.isPending) {
      setPendingAction(null);
    }
  };

  return (
    <Card className="border-purple-500/30 bg-purple-950/10">
      <CardHeader className="pb-2 pt-4 px-4">
        <CardTitle className="text-sm font-semibold text-gray-200 flex items-center gap-2">
          <Zap className="h-4 w-4 text-purple-400" />
          SOAR Quick Actions
        </CardTitle>
      </CardHeader>
      <CardContent className="px-4 pb-4 space-y-3">
        {/* Action Buttons */}
        <div className="flex flex-wrap gap-2">
          {SOAR_QUICK_ACTIONS.map((playbook) => {
            const Icon = playbook.icon;
            return (
              <Button
                key={playbook.id}
                size="sm"
                variant="outline"
                className={`border ${playbook.bgColor} text-gray-300 text-xs gap-1.5 px-2.5 py-1.5 h-auto`}
                onClick={() => handleActionClick(playbook)}
                title={playbook.description}
              >
                <Icon className={`h-3.5 w-3.5 ${playbook.color}`} />
                {playbook.name}
              </Button>
            );
          })}
        </div>

        {/* Last result inline */}
        {lastResult && (
          <div
            className={`flex items-start gap-2 p-2 rounded text-xs border ${
              lastResult.status === "success"
                ? "bg-green-900/20 border-green-700/30 text-green-300"
                : "bg-red-900/20 border-red-700/30 text-red-300"
            }`}
          >
            {lastResult.status === "success" ? (
              <CheckCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
            ) : (
              <XCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
            )}
            <div>
              <span className="font-medium">{lastResult.actionName}:</span>{" "}
              {lastResult.result}
            </div>
          </div>
        )}

        {/* Recent actions history */}
        {recentActions.length > 0 && (
          <div className="space-y-1">
            <p className="text-xs text-gray-500 dark:text-gray-400 font-medium">Recent Actions</p>
            {recentActions.slice(0, 3).map((action) => (
              <div key={action.id} className="flex items-center gap-2 text-xs">
                <Badge
                  variant="outline"
                  className={`text-[10px] px-1.5 py-0 border-0 ${
                    action.status === "success"
                      ? "bg-green-900/30 text-green-400"
                      : action.status === "failed"
                      ? "bg-red-900/30 text-red-400"
                      : "bg-yellow-900/30 text-yellow-400"
                  }`}
                >
                  {action.status}
                </Badge>
                <span className="text-gray-400 truncate">
                  {action.playbookName || action.actionType}: {action.target}
                </span>
              </div>
            ))}
          </div>
        )}
      </CardContent>

      {/* Confirmation Dialog */}
      <Dialog open={!!pendingAction} onOpenChange={handleDialogClose}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              {pendingAction && (() => {
                const Icon = pendingAction.icon;
                return <Icon className={`h-5 w-5 ${pendingAction.color}`} />;
              })()}
              Confirm: {pendingAction?.name}
            </DialogTitle>
            <DialogDescription>
              {pendingAction?.description}. This action will be logged.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="soar-target" className="text-sm">
              Target
            </Label>
            <Input
              id="soar-target"
              value={targetValue}
              onChange={(e) => setTargetValue(e.target.value)}
              placeholder={pendingAction?.placeholder ?? "Enter target"}
              className="font-mono text-sm"
            />
            {pendingAction?.id === "disable_user" || pendingAction?.id === "isolate_host" ? (
              <ContainmentImpactPreview kind={pendingAction.id === "disable_user" ? "user" : "host"} target={targetValue} />
            ) : null}
          </div>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setPendingAction(null)}
              disabled={executeMutation.isPending}
            >
              Cancel
            </Button>
            <Button
              onClick={handleConfirm}
              disabled={executeMutation.isPending || !targetValue.trim()}
              className="gap-2"
            >
              {executeMutation.isPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Zap className="h-4 w-4" />
              )}
              {executeMutation.isPending ? "Executing..." : "Execute"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
