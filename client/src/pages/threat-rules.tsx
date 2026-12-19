import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { AiDraftButton } from "@/components/AiDraftButton";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson, queryClient } from "@/lib/queryClient";
import { ShieldAlert, Hash, FileCode, Trash2, Plus, Info } from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";

interface ThreatRule {
  id: string;
  kind: "hash" | "yara";
  name: string;
  severity: string;
  enabled: boolean;
  definition: any;
  source?: string | null;
  createdAt?: string;
}

const SEVERITIES = ["critical", "high", "medium", "low"];

// A ready-to-edit YARA-subset example so operators see the exact JSON schema.
const YARA_EXAMPLE = JSON.stringify(
  {
    id: "example_rule",
    name: "Example — suspicious dropper string",
    severity: "high",
    meta: { author: "soc", ref: "internal" },
    strings: [
      { id: "$a", text: "Invoke-Expression", nocase: true },
      { id: "$b", hex: "4D 5A 90 00" },
      { id: "$c", regex: "http://[a-z0-9.]+/[a-z]{6,}", nocase: true },
    ],
    condition: "$a and ($b or $c)",
  },
  null,
  2,
);

function severityVariant(sev: string): "destructive" | "default" | "secondary" {
  if (sev === "critical" || sev === "high") return "destructive";
  if (sev === "medium") return "default";
  return "secondary";
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function ThreatRules({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();

  const { data: rules = [], isLoading, isError } = useQuery<ThreatRule[]>({
    queryKey: ["/api/threat-rules"],
  });

  // Hash-rule form state
  const [hashValue, setHashValue] = useState("");
  const [hashAlgo, setHashAlgo] = useState("auto");
  const [hashName, setHashName] = useState("");
  const [hashSeverity, setHashSeverity] = useState("high");

  // YARA-rule form state
  const [yaraName, setYaraName] = useState("");
  const [yaraSeverity, setYaraSeverity] = useState("high");
  const [yaraJson, setYaraJson] = useState(YARA_EXAMPLE);
  const [yaraError, setYaraError] = useState<string | null>(null);

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ["/api/threat-rules"] });

  const createMutation = useMutation({
    mutationFn: (data: any) => apiJson<ThreatRule>("/api/threat-rules", "POST", data),
    onSuccess: () => {
      invalidate();
      toast({ title: "Rule added", description: "Endpoint agents will pull it on their next check-in." });
    },
    onError: (error: any) => toast({ title: "Rejected", description: error?.message || "Failed to add rule", variant: "destructive" }),
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => apiJson(`/api/threat-rules/${id}`, "PATCH", { enabled }),
    onSuccess: () => invalidate(),
    onError: (error: any) => toast({ title: "Error", description: error?.message || "Failed to update rule", variant: "destructive" }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/threat-rules/${id}`, "DELETE"),
    onSuccess: () => {
      invalidate();
      toast({ title: "Rule deleted" });
    },
    onError: (error: any) => toast({ title: "Error", description: error?.message || "Failed to delete rule", variant: "destructive" }),
  });

  const submitHash = () => {
    const definition: any = { hash: hashValue.trim() };
    if (hashAlgo !== "auto") definition.algo = hashAlgo;
    createMutation.mutate(
      { kind: "hash", name: hashName.trim() || `known-bad ${hashAlgo}`, severity: hashSeverity, definition },
      { onSuccess: () => { setHashValue(""); setHashName(""); } },
    );
  };

  const submitYara = () => {
    setYaraError(null);
    let parsed: any;
    try {
      parsed = JSON.parse(yaraJson);
    } catch (e: any) {
      setYaraError(`Invalid JSON: ${e.message}`);
      return;
    }
    createMutation.mutate(
      { kind: "yara", name: yaraName.trim() || parsed?.name || "yara rule", severity: yaraSeverity, definition: parsed },
      { onError: (error: any) => setYaraError(error?.message || "Server rejected the rule") },
    );
  };

  return (
    <RoleGuard minimum="content_developer" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="Endpoint Threat-Scan Rules" icon={ShieldAlert} />}
        <div className="max-w-6xl mx-auto p-6 space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Info className="h-4 w-4" /> How this works</CardTitle>
              <CardDescription>
                Endpoint agents pull these rules and match them against files that File Integrity Monitoring
                flags as added or modified (agents must have <code>enableThreatScan</code> on). A match raises a
                <code> threat-scan</code> / <code>malware</code> security event that surfaces in the normal alert and log
                pipeline. Hash rules are matched in O(1); YARA-subset rules run a built-in engine with no external
                dependency (not the full YARA grammar — supports text/hex/regex strings and any/all/N-of-them/boolean
                conditions).
              </CardDescription>
            </CardHeader>
          </Card>

          <div className="grid md:grid-cols-2 gap-6">
            {/* Add a hash rule */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2"><Hash className="h-4 w-4" /> Add known-bad hash</CardTitle>
                <CardDescription>MD5, SHA-1 or SHA-256 (algorithm inferred from length when set to Auto).</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div>
                  <Label htmlFor="hashValue">Hash</Label>
                  <Input id="hashValue" value={hashValue} onChange={(e) => setHashValue(e.target.value)} placeholder="e.g. 44d88612fea8a8f36de82e1278abb02f" data-testid="input-hash-value" />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <Label>Algorithm</Label>
                    <Select value={hashAlgo} onValueChange={setHashAlgo}>
                      <SelectTrigger data-testid="select-hash-algo"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="auto">Auto</SelectItem>
                        <SelectItem value="md5">MD5</SelectItem>
                        <SelectItem value="sha1">SHA-1</SelectItem>
                        <SelectItem value="sha256">SHA-256</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <Label>Severity</Label>
                    <Select value={hashSeverity} onValueChange={setHashSeverity}>
                      <SelectTrigger data-testid="select-hash-severity"><SelectValue /></SelectTrigger>
                      <SelectContent>{SEVERITIES.map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}</SelectContent>
                    </Select>
                  </div>
                </div>
                <div>
                  <Label htmlFor="hashName">Name</Label>
                  <Input id="hashName" value={hashName} onChange={(e) => setHashName(e.target.value)} placeholder="e.g. EICAR test file" data-testid="input-hash-name" />
                </div>
                <Button onClick={submitHash} disabled={!hashValue.trim() || createMutation.isPending} data-testid="button-add-hash">
                  <Plus className="h-4 w-4 mr-1" /> Add hash rule
                </Button>
              </CardContent>
            </Card>

            {/* Add a YARA-subset rule */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2"><FileCode className="h-4 w-4" /> Add YARA-subset rule</CardTitle>
                <CardDescription>Compact JSON rule (id, name, strings[], condition). Validated on save.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <AiDraftButton kind="threat_rule" what="file-scan rule" size="sm"
                  example="Flag PowerShell scripts that download a file and run it with Invoke-Expression"
                  onApply={(d) => { setYaraName(String(d.name ?? "")); setYaraSeverity(String(d.severity ?? "high")); setYaraJson(String(d.json ?? "")); setYaraError(null); }} />
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <Label htmlFor="yaraName">Name (optional override)</Label>
                    <Input id="yaraName" value={yaraName} onChange={(e) => setYaraName(e.target.value)} placeholder="defaults to rule.name" data-testid="input-yara-name" />
                  </div>
                  <div>
                    <Label>Severity</Label>
                    <Select value={yaraSeverity} onValueChange={setYaraSeverity}>
                      <SelectTrigger data-testid="select-yara-severity"><SelectValue /></SelectTrigger>
                      <SelectContent>{SEVERITIES.map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}</SelectContent>
                    </Select>
                  </div>
                </div>
                <div>
                  <Label htmlFor="yaraJson">Rule JSON</Label>
                  <Textarea id="yaraJson" value={yaraJson} onChange={(e) => setYaraJson(e.target.value)} rows={12} className="font-mono text-xs" data-testid="textarea-yara-json" />
                </div>
                {yaraError && <p className="text-sm text-red-600 dark:text-red-400" data-testid="text-yara-error">{yaraError}</p>}
                <Button onClick={submitYara} disabled={createMutation.isPending} data-testid="button-add-yara">
                  <Plus className="h-4 w-4 mr-1" /> Validate &amp; add rule
                </Button>
              </CardContent>
            </Card>
          </div>

          {/* Rule list */}
          <Card>
            <CardHeader>
              <CardTitle>Managed rules ({rules.length})</CardTitle>
              <CardDescription>Disable a rule to stop distributing it without deleting it.</CardDescription>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <p className="text-sm text-muted-foreground">Loading…</p>
              ) : isError ? (
                <p className="text-sm text-red-600">Failed to load threat rules.</p>
              ) : rules.length === 0 ? (
                <p className="text-sm text-muted-foreground">No threat-scan rules yet. Add a hash or YARA-subset rule above.</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Kind</TableHead>
                      <TableHead>Name</TableHead>
                      <TableHead>Detail</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Enabled</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((r) => (
                      <TableRow key={r.id} data-testid={`row-rule-${r.id}`}>
                        <TableCell><Badge variant="outline">{r.kind}</Badge></TableCell>
                        <TableCell className="font-medium">{r.name}</TableCell>
                        <TableCell className="font-mono text-xs max-w-xs truncate">
                          {r.kind === "hash" ? `${r.definition?.algo || "auto"}:${r.definition?.hash || ""}` : (r.definition?.id || "")}
                        </TableCell>
                        <TableCell><Badge variant={severityVariant(r.severity)}>{r.severity}</Badge></TableCell>
                        <TableCell>
                          <Switch
                            checked={r.enabled}
                            onCheckedChange={(enabled) => toggleMutation.mutate({ id: r.id, enabled })}
                            data-testid={`switch-enabled-${r.id}`}
                          />
                        </TableCell>
                        <TableCell className="text-right">
                          <Button variant="ghost" size="sm" onClick={() => { if (confirm(`Delete threat rule "${r.name}"? This cannot be undone.`)) deleteMutation.mutate(r.id); }} aria-label={`Delete threat rule ${r.id}`} data-testid={`button-delete-${r.id}`}>
                            <Trash2 className="h-4 w-4 text-red-600" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </RoleGuard>
  );
}
