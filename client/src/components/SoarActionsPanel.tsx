import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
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
  FileX,
  UserX,
  CheckCircle,
  XCircle,
  Loader2,
  Zap,
  Ticket,
} from "lucide-react";

interface SoarActionsPanelProps {
  alertId?: string;
  offenseId?: string;
  sourceIp?: string | null;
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

const PLAYBOOKS = [
  {
    id: "block_ip",
    name: "Block IP",
    icon: Shield,
    color: "text-red-400",
    bgColor: "hover:bg-red-900/20 border-red-800/30",
    description: "Add IP to firewall block list",
  },
  {
    id: "create_ticket",
    name: "Create Ticket",
    icon: Ticket,
    color: "text-blue-400",
    bgColor: "hover:bg-blue-900/20 border-blue-800/30",
    description: "Open incident ticket in ticketing system",
  },
  {
    id: "isolate_host",
    name: "Isolate Host",
    icon: Server,
    color: "text-orange-400",
    bgColor: "hover:bg-orange-900/20 border-orange-800/30",
    description: "Isolate endpoint from network",
  },
  {
    id: "quarantine_file",
    name: "Quarantine File",
    icon: FileX,
    color: "text-yellow-400",
    bgColor: "hover:bg-yellow-900/20 border-yellow-800/30",
    description: "Remove file from all endpoints",
  },
  {
    id: "disable_user",
    name: "Disable User",
    icon: UserX,
    color: "text-purple-400",
    bgColor: "hover:bg-purple-900/20 border-purple-800/30",
    description: "Lock user account immediately",
  },
] as const;

function getDefaultTarget(actionId: string, sourceIp?: string | null, alertTitle?: string): string {
  switch (actionId) {
    case "block_ip":
    case "isolate_host":
      return sourceIp || "";
    case "create_ticket":
      return alertTitle || "";
    case "quarantine_file":
      return "";
    case "disable_user":
      return "";
    default:
      return sourceIp || "";
  }
}

export function SoarActionsPanel({ alertId, offenseId, sourceIp, alertTitle }: SoarActionsPanelProps) {
  const queryClient = useQueryClient();
  const [pendingAction, setPendingAction] = useState<(typeof PLAYBOOKS)[number] | null>(null);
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

  const executeMutation = useMutation({
    mutationFn: (body: { actionType: string; target: string; alertId?: string; offenseId?: string; playbookName?: string }) =>
      apiJson<ExecuteResponse>("/api/soar/execute", "POST", body),
    onSuccess: (data) => {
      setLastResult({
        actionName: pendingAction?.name ?? "Action",
        result: data.result,
        status: data.status,
      });
      queryClient.invalidateQueries({ queryKey: actionsQueryKey });
      setPendingAction(null);
    },
    onError: () => {
      setLastResult({
        actionName: pendingAction?.name ?? "Action",
        result: "Action failed. Please try again.",
        status: "failed",
      });
      setPendingAction(null);
    },
  });

  const handleActionClick = (playbook: (typeof PLAYBOOKS)[number]) => {
    const defaultTarget = getDefaultTarget(playbook.id, sourceIp, alertTitle);
    setTargetValue(defaultTarget);
    setPendingAction(playbook);
    setLastResult(null);
  };

  const handleConfirm = () => {
    if (!pendingAction || !targetValue.trim()) return;
    executeMutation.mutate({
      actionType: pendingAction.id,
      target: targetValue.trim(),
      alertId,
      offenseId,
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
          {PLAYBOOKS.map((playbook) => {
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
              placeholder={
                pendingAction?.id === "block_ip" || pendingAction?.id === "isolate_host"
                  ? "e.g. 192.168.1.1"
                  : pendingAction?.id === "quarantine_file"
                  ? "e.g. sha256:abc123..."
                  : pendingAction?.id === "disable_user"
                  ? "e.g. username"
                  : "Enter target"
              }
              className="font-mono text-sm"
            />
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
