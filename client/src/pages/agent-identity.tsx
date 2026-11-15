/**
 * Agent Identity console.
 *
 * WHY THIS PAGE EXISTS. The Agent Identity Service already registers, verifies
 * and revokes AI agents over its API. Revocation is its containment control —
 * the one action that stops a compromised or misbehaving agent — and without a
 * console it was reachable only by curl. A containment control an analyst cannot
 * reach during an incident is not a containment control.
 *
 * WHAT IT REFUSES TO DO. It does not render liveness as a green dot. The service
 * distinguishes "revoked", "type revoked" and "expired", and those demand
 * completely different responses: a revoked agent means someone already contained
 * it, an expired one means a spawner is not re-registering, and a type revocation
 * means every agent of that kind is down. Collapsing them into one red badge
 * would throw away the only part of the answer that tells you what to do, so the
 * reason is always shown next to the state.
 */

import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiJson, queryClient, apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Fingerprint, ShieldOff, Loader2, KeyRound, AlertTriangle, Clock } from "lucide-react";
import { formatDateTime } from "@/lib/clock";

interface AgentIdentityRow {
  id: string;
  instanceId: string;
  agentType: string;
  agentConfigHash: string | null;
  ownerPrincipal: string | null;
  allowedCapabilities: string[];
  policyHash: string;
  sessionContext: string | null;
  status: string;
  issuedAt: string;
  expiresAt: string;
  lastAttestedAt: string | null;
  revokedAt: string | null;
  revokedReason: string | null;
}

interface PubkeyInfo {
  algorithm: string;
  publicKey: string;
  issuer: string;
  attestationTtlSecs: number;
  requestSkewSecs: number;
  capabilities: Record<string, "allow" | "escalate">;
}

const shortId = (v: string) => (v.length > 12 ? `${v.slice(0, 8)}…${v.slice(-4)}` : v);
const fmt = (v: string | null) => (formatDateTime(v));

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function AgentIdentityPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [revoking, setRevoking] = useState<AgentIdentityRow | null>(null);
  const [reason, setReason] = useState("");
  const [revokeWholeType, setRevokeWholeType] = useState(false);

  const { data, isLoading } = useQuery<{ identities: AgentIdentityRow[]; count: number }>({
    queryKey: ["/api/ais/identities", statusFilter],
    queryFn: () =>
      apiJson(`/api/ais/identities?limit=200${statusFilter !== "all" ? `&status=${statusFilter}` : ""}`),
    refetchInterval: 30_000,
  });

  const { data: pubkey } = useQuery<PubkeyInfo>({
    queryKey: ["/api/ais/pubkey"],
    queryFn: () => apiJson("/api/ais/pubkey"),
    staleTime: 5 * 60_000,
  });

  const revoke = useMutation({
    mutationFn: async () => {
      if (!revoking) return;
      const path = revokeWholeType ? "/api/ais/revoke-type" : "/api/ais/revoke";
      const body = revokeWholeType
        ? { agentType: revoking.agentType, reason }
        : { instanceId: revoking.instanceId, reason };
      // B42 (bundle-023 candidate, verified real): apiRequest's signature is
      // (url, method, data) — the swapped call fetched a URL literally named
      // "POST", so agent revocation ALWAYS failed.
      const res = await apiRequest(path, "POST", body);
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || "revocation failed");
      return res.json();
    },
    onSuccess: () => {
      toast({
        title: revokeWholeType ? "Agent type revoked" : "Agent revoked",
        // The property worth telling the operator, because it is what makes
        // this a containment action rather than a flag: the token the agent
        // already holds does not save it.
        description: "Effective on the agent's next request — an already-issued attestation will not be accepted.",
      });
      setRevoking(null); setReason(""); setRevokeWholeType(false);
      queryClient.invalidateQueries({ queryKey: ["/api/ais/identities"] });
    },
    onError: (e: any) => toast({ title: "Revocation failed", description: e.message, variant: "destructive" }),
  });

  const rows = data?.identities ?? [];
  const now = Date.now();

  /**
   * Liveness with its REASON. Mirrors the server's ordering deliberately:
   * revocation is reported ahead of expiry, because a revoked-then-expired
   * agent is a containment event and "expired" would bury that.
   */
  const liveness = (r: AgentIdentityRow): { label: string; tone: string; detail: string | null } => {
    if (r.status === "revoked") {
      return { label: "Revoked", tone: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30",
        detail: r.revokedReason ? `${r.revokedReason} — ${fmt(r.revokedAt)}` : `revoked ${fmt(r.revokedAt)}` };
    }
    if (Date.parse(r.expiresAt) < now) {
      return { label: "Expired", tone: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
        detail: `identity lapsed ${fmt(r.expiresAt)} — the spawner is not re-registering` };
    }
    return { label: "Active", tone: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
      detail: null };
  };

  const counts = {
    active: rows.filter((r) => r.status === "active" && Date.parse(r.expiresAt) >= now).length,
    revoked: rows.filter((r) => r.status === "revoked").length,
    expired: rows.filter((r) => r.status !== "revoked" && Date.parse(r.expiresAt) < now).length,
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-background text-foreground">
        <EmbeddableHeader embedded={embedded} title="Agent Identity" icon={Fingerprint} showRefresh={true}>
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger className="w-40"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All statuses</SelectItem>
              <SelectItem value="active">Active</SelectItem>
              <SelectItem value="revoked">Revoked</SelectItem>
            </SelectContent>
          </Select>
        </EmbeddableHeader>

        <div className="px-6 py-6 space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <Card><CardContent className="pt-6">
              <p className="text-xs text-muted-foreground">Live agents</p>
              <p className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">{counts.active}</p>
            </CardContent></Card>
            <Card><CardContent className="pt-6">
              <p className="text-xs text-muted-foreground">Revoked</p>
              <p className="text-2xl font-bold text-red-600 dark:text-red-400">{counts.revoked}</p>
            </CardContent></Card>
            <Card><CardContent className="pt-6">
              <p className="text-xs text-muted-foreground">Expired</p>
              <p className="text-2xl font-bold text-amber-600 dark:text-amber-400">{counts.expired}</p>
            </CardContent></Card>
            <Card><CardContent className="pt-6">
              <p className="text-xs text-muted-foreground">Attestation lifetime</p>
              <p className="text-2xl font-bold">
                {pubkey ? `${Math.round(pubkey.attestationTtlSecs / 60)} min` : "—"}
              </p>
            </CardContent></Card>
          </div>

          {/* The claim this page rests on, stated rather than assumed. An operator
              deciding whether to trust a verdict needs to know what the signature
              actually proves. */}
          <Card className="border-cyan-500/30 bg-cyan-500/5">
            <CardContent className="pt-6 flex gap-3">
              <KeyRound className="h-5 w-5 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5" />
              <div className="text-sm space-y-1">
                <p>
                  Each agent generated its own {pubkey?.algorithm ?? "Ed25519"} key pair at spawn and registered
                  only the public half. A verified request signature therefore proves possession of a key
                  ExSIEM has never held.
                </p>
                <p className="text-muted-foreground">
                  It does not attest the agent's runtime: an attacker who already controls the agent's host can
                  steal the key and sign valid requests. What this gives you is attribution and instant
                  containment, not proof that the runtime is honest.
                </p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle className="text-base">Registered agent instances</CardTitle></CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center gap-2 py-8 text-muted-foreground">
                  <Loader2 className="h-4 w-4 animate-spin" /> Loading agents…
                </div>
              ) : rows.length === 0 ? (
                <div className="py-8 text-sm text-muted-foreground">
                  No agents registered. An agent is registered by its spawner via{" "}
                  <code className="text-xs">POST /api/ais/register</code> — see{" "}
                  <span className="font-mono text-xs">docs/AGENT_IDENTITY_SERVICE.md</span>.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="text-xs text-muted-foreground border-b border-border">
                      <tr>
                        <th className="text-left py-2 pr-4">State</th>
                        <th className="text-left py-2 pr-4">Agent type</th>
                        <th className="text-left py-2 pr-4">Instance</th>
                        <th className="text-left py-2 pr-4">Owner</th>
                        <th className="text-left py-2 pr-4">Capabilities</th>
                        <th className="text-left py-2 pr-4">Last attested</th>
                        <th className="text-right py-2"></th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((r) => {
                        const l = liveness(r);
                        const caps = r.allowedCapabilities ?? [];
                        return (
                          <tr key={r.id} className="border-b border-border/50 align-top">
                            <td className="py-3 pr-4">
                              <Badge variant="outline" className={l.tone}>{l.label}</Badge>
                              {/* The reason, never collapsed away — it is the part
                                  that says what to do next. */}
                              {l.detail && (
                                <p className="text-xs text-muted-foreground mt-1 max-w-[15rem]">{l.detail}</p>
                              )}
                            </td>
                            <td className="py-3 pr-4 font-mono text-xs">{r.agentType}</td>
                            <td className="py-3 pr-4 font-mono text-xs" title={r.instanceId}>
                              {shortId(r.instanceId)}
                            </td>
                            <td className="py-3 pr-4">{r.ownerPrincipal ?? <span className="text-muted-foreground">unattributed</span>}</td>
                            <td className="py-3 pr-4">
                              <div className="flex flex-wrap gap-1 max-w-[18rem]">
                                {caps.length === 0 && <span className="text-xs text-muted-foreground">none</span>}
                                {caps.map((c) => {
                                  const tier = pubkey?.capabilities?.[c];
                                  return (
                                    <Badge key={c} variant="outline"
                                      className={tier === "escalate"
                                        ? "text-xs bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30"
                                        : "text-xs"}
                                      title={tier === "escalate"
                                        ? "Consequential: granted, but each use still steps up to a human decision"
                                        : "Routine: allowed when granted"}>
                                      {c}
                                    </Badge>
                                  );
                                })}
                              </div>
                            </td>
                            <td className="py-3 pr-4 text-xs text-muted-foreground">
                              <span className="inline-flex items-center gap-1">
                                <Clock className="h-3 w-3" />{fmt(r.lastAttestedAt)}
                              </span>
                            </td>
                            <td className="py-3 text-right">
                              {r.status === "active" && (
                                <Button size="sm" variant="outline"
                                  className="border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10"
                                  onClick={() => { setRevoking(r); setReason(""); setRevokeWholeType(false); }}>
                                  <ShieldOff className="h-3 w-3 mr-1" /> Revoke
                                </Button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Revocation. A reason is REQUIRED, not optional — it is what the audit
            record and the resulting alert will carry, and "revoked by someone,
            for something" is not an incident record. */}
        {revoking && (
          <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4"
            onClick={() => !revoke.isPending && setRevoking(null)}>
            <Card className="w-full max-w-lg" onClick={(e) => e.stopPropagation()}>
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <ShieldOff className="h-4 w-4 text-red-500" />
                  Revoke {revokeWholeType ? "every agent of this type" : "this agent instance"}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="text-sm space-y-1">
                  <p><span className="text-muted-foreground">Type:</span>{" "}
                    <span className="font-mono text-xs">{revoking.agentType}</span></p>
                  <p><span className="text-muted-foreground">Instance:</span>{" "}
                    <span className="font-mono text-xs">{revoking.instanceId}</span></p>
                  <p><span className="text-muted-foreground">Owner:</span> {revoking.ownerPrincipal ?? "unattributed"}</p>
                </div>

                <div>
                  <label className="text-sm font-medium">Reason (required)</label>
                  <Input value={reason} onChange={(e) => setReason(e.target.value)}
                    placeholder="e.g. host compromised, confirmed in SEC-4412"
                    className="mt-1" />
                  <p className="text-xs text-muted-foreground mt-1">
                    Carried into the audit record and into any alert this raises.
                  </p>
                </div>

                <label className="flex items-start gap-2 text-sm cursor-pointer">
                  <input type="checkbox" checked={revokeWholeType} className="mt-1"
                    onChange={(e) => setRevokeWholeType(e.target.checked)} />
                  <span>
                    Revoke the entire agent <strong>type</strong>
                    <span className="block text-xs text-muted-foreground">
                      Stops every instance of <span className="font-mono">{revoking.agentType}</span> at once,
                      including instances not listed here. Use when the model version or tool configuration
                      itself is the problem.
                    </span>
                  </span>
                </label>

                {revokeWholeType && (
                  <div className="flex gap-2 text-xs p-3 rounded border border-amber-500/30 bg-amber-500/10">
                    <AlertTriangle className="h-4 w-4 text-amber-500 shrink-0" />
                    <span>
                      This is the largest containment action available and requires admin rights. Every agent of
                      this type stops working on its next request.
                    </span>
                  </div>
                )}

                <div className="flex justify-end gap-2">
                  <Button variant="ghost" onClick={() => setRevoking(null)} disabled={revoke.isPending}>Cancel</Button>
                  <Button variant="destructive" disabled={!reason.trim() || revoke.isPending}
                    onClick={() => revoke.mutate()}>
                    {revoke.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                    Revoke
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        )}
      </div>
    </RoleGuard>
  );
}
