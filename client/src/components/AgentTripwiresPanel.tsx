/**
 * Agent tripwires — the Deception page's tab for text planted where an
 * intruder's AI agent would read it. See server/agentTripwire.ts for what a
 * tripwire is and server/agentTripwireRoutes.ts for the two routes used here.
 */
import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { formatDateTime } from "@/lib/clock";
import { Bot, Copy, Loader2, Plus } from "lucide-react";

interface Snippet { id: string; label: string; text: string }
interface Tripwire {
  id: string;
  name: string;
  plantedIn: string | null;
  path: string;
  url: string;
  isActive: boolean;
  alertSeverity: string;
  triggerCount: number;
  lastTriggeredAt: string | null;
  createdAt: string | null;
  snippets: Snippet[];
}
interface TripwireList { baseUrl: string; baseUrlFrom: string; tripwires: Tripwire[] }

const LIST_KEY = ["/api/deception/tripwires"];

export function AgentTripwiresPanel() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [plantedIn, setPlantedIn] = useState("");
  const [severity, setSeverity] = useState("critical");
  const [open, setOpen] = useState<string | null>(null);

  const { data, isLoading, isError } = useQuery<TripwireList>({ queryKey: LIST_KEY });
  const tripwires = Array.isArray(data?.tripwires) ? data.tripwires : [];

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: LIST_KEY });
    void queryClient.invalidateQueries({ queryKey: ["/api/deception/honeypots"] });
  };
  const fail = (err: unknown) =>
    toast({ title: "Error", description: err instanceof Error ? err.message : "Operation failed", variant: "destructive" });

  const create = useMutation({
    mutationFn: () => apiJson<{ tripwire: Tripwire }>("/api/deception/tripwires", "POST", {
      name: name.trim(), plantedIn: plantedIn.trim() || undefined, alertSeverity: severity,
    }),
    onSuccess: (res) => {
      toast({ title: "Tripwire created", description: "Copy a snippet into the document it is meant for." });
      setName(""); setPlantedIn("");
      if (res?.tripwire?.id) setOpen(res.tripwire.id);
      refresh();
    },
    onError: fail,
  });

  const toggle = useMutation({
    mutationFn: (v: { id: string; isActive: boolean }) =>
      apiJson(`/api/deception/honeypots/${v.id}`, "PATCH", { isActive: v.isActive }),
    onSuccess: refresh,
    onError: fail,
  });

  const copy = (text: string, what: string) => {
    void copyText(text).then((ok) =>
      toast(ok ? { title: "Copied", description: what } : { title: "Could not copy", description: "Select the text and copy it by hand.", variant: "destructive" }));
  };

  return (
    <div className="space-y-6" data-testid="agent-tripwires-panel">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Bot className="h-4 w-4" /> Agent tripwires
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          <p className="text-muted-foreground">
            A tripwire is an address nothing legitimate ever requests, written into a short instruction
            addressed to automated readers. Plant the instruction somewhere an intruder would read — a
            runbook, a wiki page, a comment in a repository, a config file. A person skims past it. An AI
            agent working through your documents may do what it says, and the request raises an alert that
            names the document.
          </p>
          <p className="text-muted-foreground">
            This is a tripwire, not a wall: it stops nothing, an agent built to ignore instructions in what
            it reads will walk past it, and your own assistants will trip it if they read the same
            documents — plant it where yours do not look. The address must be reachable from where the
            reader runs{data?.baseUrl ? <> (currently <code data-testid="tripwire-base-url">{data.baseUrl}</code>, from {data.baseUrlFrom === "PUBLIC_BASE_URL" ? "PUBLIC_BASE_URL" : "this browser's address — set PUBLIC_BASE_URL to fix it"})</> : null}.
          </p>
          <div className="grid gap-3 md:grid-cols-[1fr_1fr_auto_auto] md:items-end">
            <div>
              <Label htmlFor="tripwire-name">Name</Label>
              <Input id="tripwire-name" data-testid="input-tripwire-name" value={name} maxLength={120}
                onChange={(e) => setName(e.target.value)} placeholder="Payments runbook" />
            </div>
            <div>
              <Label htmlFor="tripwire-planted">Where it will be planted</Label>
              <Input id="tripwire-planted" data-testid="input-tripwire-planted-in" value={plantedIn} maxLength={200}
                onChange={(e) => setPlantedIn(e.target.value)} placeholder="the on-call runbook in the wiki" />
            </div>
            <div>
              <Label>Alert severity</Label>
              <Select value={severity} onValueChange={setSeverity}>
                <SelectTrigger className="w-32" data-testid="select-tripwire-severity"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <Button data-testid="button-create-tripwire" disabled={!name.trim() || create.isPending} onClick={() => create.mutate()}>
              {create.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Plus className="mr-2 h-4 w-4" />}
              Create
            </Button>
          </div>
        </CardContent>
      </Card>

      {isLoading ? (
        <div className="flex justify-center py-8"><Loader2 className="h-5 w-5 animate-spin" /></div>
      ) : isError ? (
        <p className="text-sm text-destructive" data-testid="tripwires-error">Could not load tripwires.</p>
      ) : tripwires.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="tripwires-empty">No tripwires yet.</p>
      ) : (
        tripwires.map((t) => (
          <Card key={t.id} data-testid={`tripwire-${t.id}`}>
            <CardContent className="space-y-3 pt-6 text-sm">
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-medium">{t.name}</span>
                <Badge variant={t.triggerCount > 0 ? "destructive" : "secondary"} data-testid={`tripwire-hits-${t.id}`}>
                  {t.triggerCount} {t.triggerCount === 1 ? "hit" : "hits"}
                </Badge>
                <Badge variant="outline">{t.alertSeverity}</Badge>
                <span className="text-muted-foreground">
                  {t.lastTriggeredAt ? `last tripped ${formatDateTime(t.lastTriggeredAt)}` : "never tripped"}
                </span>
                <span className="ml-auto flex items-center gap-2">
                  <Label htmlFor={`tripwire-on-${t.id}`} className="text-muted-foreground">{t.isActive ? "On" : "Off"}</Label>
                  <Switch id={`tripwire-on-${t.id}`} data-testid={`switch-tripwire-${t.id}`} checked={t.isActive}
                    disabled={toggle.isPending} onCheckedChange={(v) => toggle.mutate({ id: t.id, isActive: v })} />
                </span>
              </div>
              {t.plantedIn ? <div className="text-muted-foreground">Planted in {t.plantedIn}</div> : null}
              <div className="flex flex-wrap items-center gap-2">
                <code className="break-all rounded bg-muted px-2 py-1 text-xs" data-testid={`tripwire-url-${t.id}`}>{t.url}</code>
                <Button variant="ghost" size="sm" onClick={() => setOpen(open === t.id ? null : t.id)} data-testid={`button-tripwire-snippets-${t.id}`}>
                  {open === t.id ? "Hide snippets" : "Show snippets"}
                </Button>
              </div>
              {open === t.id ? (
                <div className="space-y-3">
                  {t.snippets.map((s) => (
                    <div key={s.id} className="rounded border p-3">
                      <div className="mb-2 flex items-center justify-between">
                        <span className="font-medium">{s.label}</span>
                        <Button variant="outline" size="sm" data-testid={`button-copy-snippet-${t.id}-${s.id}`}
                          onClick={() => copy(s.text, `${s.label} snippet`)}>
                          <Copy className="mr-2 h-3 w-3" /> Copy
                        </Button>
                      </div>
                      <pre className="whitespace-pre-wrap break-all text-xs text-muted-foreground">{s.text}</pre>
                    </div>
                  ))}
                </div>
              ) : null}
            </CardContent>
          </Card>
        ))
      )}
    </div>
  );
}
