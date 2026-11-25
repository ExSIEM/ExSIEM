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
import { AgentInventoryCard } from "@/components/AgentInventoryCard";
import { formatDateTime } from "@/lib/clock";
import { Bot, Copy, KeyRound, Loader2, Plus } from "lucide-react";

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
const DECOY_KEY = ["/api/deception/agent-decoys"];

interface Decoy {
  id: string;
  name: string;
  format: string | null;
  formatLabel: string | null;
  plantedIn: string | null;
  isActive: boolean;
  alertSeverity: string;
  triggerCount: number;
  lastTriggeredAt: string | null;
  plant: { file: string; text: string; note: string } | null;
}
interface DecoyList { formats: { id: string; label: string }[]; decoys: Decoy[] }

/** Decoy credentials: a generated secret and the lines to paste into a file an agent reads. */
function AgentDecoysCard() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [plantedIn, setPlantedIn] = useState("");
  const [format, setFormat] = useState("env");
  const [open, setOpen] = useState<string | null>(null);
  const { data, isLoading, isError } = useQuery<DecoyList>({ queryKey: DECOY_KEY });
  const decoys = Array.isArray(data?.decoys) ? data.decoys : [];
  const formats = Array.isArray(data?.formats) ? data.formats : [];
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: DECOY_KEY });
    void queryClient.invalidateQueries({ queryKey: ["/api/deception/honey-tokens"] });
  };
  const fail = (err: unknown) =>
    toast({ title: "Error", description: err instanceof Error ? err.message : "Operation failed", variant: "destructive" });
  const create = useMutation({
    mutationFn: () => apiJson<{ decoy: Decoy }>("/api/deception/agent-decoys", "POST", { name: name.trim(), format, plantedIn: plantedIn.trim() || undefined }),
    onSuccess: (res) => {
      toast({ title: "Decoy credential created", description: "Paste the lines into the file it is meant for." });
      setName(""); setPlantedIn("");
      if (res?.decoy?.id) setOpen(res.decoy.id);
      refresh();
    },
    onError: fail,
  });
  const toggle = useMutation({
    mutationFn: (v: { id: string; isActive: boolean }) => apiJson(`/api/deception/honeypots/${v.id}`, "PATCH", { isActive: v.isActive }),
    onSuccess: refresh,
    onError: fail,
  });
  const copy = (text: string) => {
    void copyText(text).then((ok) =>
      toast(ok ? { title: "Copied", description: "Lines to plant" } : { title: "Could not copy", description: "Select the text and copy it by hand.", variant: "destructive" }));
  };

  return (
    <Card data-testid="agent-decoys-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base"><KeyRound className="h-4 w-4" /> Decoy credentials</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <p className="text-muted-foreground">
          An agent with a shell reads <code>.env</code>, the MCP client&apos;s config, <code>~/.aws/credentials</code> and the shell
          history first, and tries what it finds. A decoy is a secret that belongs to nothing, with the lines to paste into
          one of those files. If the value ever appears in a log, the alert names the file it was planted in.
        </p>
        <p className="text-muted-foreground">
          A use is seen only in logs that carry the value: process command lines, web or proxy logs that record the URL
          or header, and — for the AWS form — CloudTrail. A decoy that is read and never used raises nothing; a tripwire
          above fires on the read.
        </p>
        <div className="grid gap-3 md:grid-cols-[1fr_1fr_auto_auto] md:items-end">
          <div>
            <Label htmlFor="decoy-name">Name</Label>
            <Input id="decoy-name" data-testid="input-decoy-name" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} placeholder="Payments key" />
          </div>
          <div>
            <Label htmlFor="decoy-planted">Host and file it will be planted in</Label>
            <Input id="decoy-planted" data-testid="input-decoy-planted-in" value={plantedIn} maxLength={200} onChange={(e) => setPlantedIn(e.target.value)} placeholder="build-07:/srv/payments/.env" />
          </div>
          <div>
            <Label>File</Label>
            <Select value={format} onValueChange={setFormat}>
              <SelectTrigger className="w-48" data-testid="select-decoy-format"><SelectValue /></SelectTrigger>
              <SelectContent>
                {formats.map((f) => <SelectItem key={f.id} value={f.id}>{f.label}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>
          <Button data-testid="button-create-decoy" disabled={!name.trim() || create.isPending} onClick={() => create.mutate()}>
            {create.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Plus className="mr-2 h-4 w-4" />}
            Create
          </Button>
        </div>
        {isLoading ? (
          <div className="flex justify-center py-4"><Loader2 className="h-5 w-5 animate-spin" /></div>
        ) : isError ? (
          <p className="text-destructive" data-testid="decoys-error">Could not load decoy credentials.</p>
        ) : decoys.length === 0 ? (
          <p className="text-muted-foreground" data-testid="decoys-empty">No decoy credentials yet.</p>
        ) : decoys.map((d) => (
          <div key={d.id} className="space-y-2 rounded border p-3" data-testid={`decoy-${d.id}`}>
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-medium">{d.name}</span>
              {d.formatLabel ? <Badge variant="outline">{d.formatLabel}</Badge> : null}
              <Badge variant={d.triggerCount > 0 ? "destructive" : "secondary"} data-testid={`decoy-hits-${d.id}`}>
                {d.triggerCount} {d.triggerCount === 1 ? "use" : "uses"}
              </Badge>
              <span className="text-muted-foreground">{d.lastTriggeredAt ? `last used ${formatDateTime(d.lastTriggeredAt)}` : "never used"}</span>
              <span className="ml-auto flex items-center gap-2">
                <Label htmlFor={`decoy-on-${d.id}`} className="text-muted-foreground">{d.isActive ? "On" : "Off"}</Label>
                <Switch id={`decoy-on-${d.id}`} data-testid={`switch-decoy-${d.id}`} checked={d.isActive} disabled={toggle.isPending}
                  onCheckedChange={(v) => toggle.mutate({ id: d.id, isActive: v })} />
              </span>
            </div>
            {d.plantedIn ? <div className="text-muted-foreground">Planted in {d.plantedIn}</div> : null}
            {d.plant ? (
              <>
                <Button variant="ghost" size="sm" onClick={() => setOpen(open === d.id ? null : d.id)} data-testid={`button-decoy-lines-${d.id}`}>
                  {open === d.id ? "Hide lines" : "Show lines to plant"}
                </Button>
                {open === d.id ? (
                  <div className="rounded border p-3">
                    <div className="mb-2 flex items-center justify-between">
                      <span className="font-medium">{d.plant.file}</span>
                      <Button variant="outline" size="sm" data-testid={`button-copy-decoy-${d.id}`} onClick={() => copy(d.plant?.text ?? "")}>
                        <Copy className="mr-2 h-3 w-3" /> Copy
                      </Button>
                    </div>
                    <pre className="whitespace-pre-wrap break-all text-xs text-muted-foreground">{d.plant.text}</pre>
                    <p className="mt-2 text-xs text-muted-foreground">{d.plant.note}</p>
                  </div>
                ) : null}
              </>
            ) : null}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}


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
      <AgentDecoysCard />
      <AgentInventoryCard />
    </div>
  );
}
