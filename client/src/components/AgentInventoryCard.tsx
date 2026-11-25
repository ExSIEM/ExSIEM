/**
 * Agents seen in the logs — the list server/agentInventory.ts builds: which AI
 * agents, model servers and tool servers ran, on which host, as whom, and
 * which model APIs were reached from there.
 */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { Loader2, Radar } from "lucide-react";

interface InventoryEntry {
  host: string;
  user: string | null;
  agentId: string;
  agent: string;
  role: string;
  evidence: string[];
  firstSeen: string;
  lastSeen: string;
  events: number;
  modelHosts: string[];
  toolServers: string[];
  sampleCommand: string | null;
}
interface Inventory { hours: number; linesRead: number; truncated: boolean; agents: InventoryEntry[] }

const EVIDENCE_LABEL: Record<string, string> = { process: "process started", pace: "shell at a model's pace", network: "model API traffic" };

export function AgentInventoryCard() {
  const [hours, setHours] = useState("24");
  const { data, isLoading, isError } = useQuery<Inventory>({ queryKey: [`/api/estate/ai-agents?hours=${hours}`] });
  const agents = Array.isArray(data?.agents) ? data.agents : [];

  return (
    <Card data-testid="agent-inventory-card">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <Radar className="h-4 w-4" /> Agents seen in your logs
          <span className="ml-auto">
            <Select value={hours} onValueChange={setHours}>
              <SelectTrigger className="w-36" data-testid="select-inventory-hours"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="24">Last 24 hours</SelectItem>
                <SelectItem value="72">Last 3 days</SelectItem>
                <SelectItem value="168">Last 7 days</SelectItem>
              </SelectContent>
            </Select>
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          Coding agents, agent frameworks, local model servers and tool servers that were started, shells driven at a
          model&apos;s pace, and hosts that reached a model API — one row per host, user and agent. It lists what the
          logs record: process logs with command lines for the first two, DNS or proxy logs for the last. An agent is
          recognised by name, so one that is not on the list appears only by its pace or its traffic, and a different
          program with the same name is listed as that agent.
        </p>
        {isLoading ? (
          <div className="flex justify-center py-4"><Loader2 className="h-5 w-5 animate-spin" /></div>
        ) : isError ? (
          <p className="text-destructive" data-testid="inventory-error">Could not load the agent inventory.</p>
        ) : agents.length === 0 ? (
          <p className="text-muted-foreground" data-testid="inventory-empty">
            No agent evidence in the last {data?.hours ?? hours} hours of logs. That is what the logs say, not proof none ran.
          </p>
        ) : (
          <>
            {data?.truncated ? (
              <p className="text-amber-600" data-testid="inventory-truncated">
                Only the newest {formatNumber(data.linesRead)} matching lines were read; older evidence in this window is not shown.
              </p>
            ) : null}
            {agents.map((a) => (
              <div key={`${a.host}|${a.user ?? ""}|${a.agentId}`} className="space-y-1 rounded border p-3" data-testid={`inventory-row-${a.agentId}`}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{a.agent}</span>
                  <Badge variant="outline">{a.role}</Badge>
                  <span className="text-muted-foreground">on {a.host}{a.user ? ` as ${a.user}` : ""}</span>
                  <span className="ml-auto text-muted-foreground">last seen {formatDateTime(a.lastSeen)}</span>
                </div>
                <div className="flex flex-wrap gap-2">
                  {a.evidence.map((e) => <Badge key={e} variant="secondary">{EVIDENCE_LABEL[e] ?? e}</Badge>)}
                </div>
                {a.modelHosts.length ? <div className="text-muted-foreground">Model APIs reached from this host: {a.modelHosts.join(", ")}</div> : null}
                {a.toolServers.length ? <div className="text-muted-foreground">Tool servers: {a.toolServers.join(", ")}</div> : null}
                {a.sampleCommand ? <pre className="whitespace-pre-wrap break-all text-xs text-muted-foreground">{a.sampleCommand}</pre> : null}
              </div>
            ))}
          </>
        )}
      </CardContent>
    </Card>
  );
}
