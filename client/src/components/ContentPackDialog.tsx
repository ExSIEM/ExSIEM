/**
 * Share rules and parsers as a file (server/contentPack.ts).
 *
 * EXPORT: tick this tenant's own rules and parsers — a search box over each
 * list, "select all matching" — name the pack, and download one signed file.
 *
 * IMPORT: choose the file. Before anything is written the server says what is
 * in it, who signed it and whether that signer is trusted here, which items it
 * would refuse and why, and which names each chosen tenant already has. Then
 * pick the tenants to import into — the same searchable, tick-per-tenant list
 * as everywhere else (components/TenantPicker) — and import. Content arrives
 * disabled unless "enable" is ticked.
 *
 * #StumpIndustriesLLC;)
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, FileDown, FileUp, Loader2, ShieldAlert, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { TenantPickerBody, type TenantChoice } from "@/components/TenantPicker";
import { useRole } from "@/hooks/useRole";

interface RuleRow { id: string; name: string; severity?: string; outputSeverity?: string; isEnabled?: boolean; inherited?: unknown }
interface ParserRow { id: string; name: string; tenantId?: string | null; inherited?: unknown; isEnabled?: boolean }
interface Target { id: string; name: string; path: string[]; current: boolean }
interface Verification { signed: boolean; trusted: boolean; own: boolean; keyId: string | null; signerLabel: string | null; digest: string }
interface Preview {
  pack: { name: string; description: string; createdAt: string | null };
  verification: Verification;
  needsAcceptUnverified: boolean;
  summary: { rules: { total: number; ok: number }; parsers: { total: number; ok: number }; refused: Array<{ kind: string; name: string; reason: string }> };
  targets: Array<{ tenantId: string; tenantName: string; conflicts: { rules: string[]; parsers: string[] } }>;
}
interface ImportResult {
  enabled: boolean;
  imported: { rules: number; parsers: number; tenants: number };
  replaced?: { rules: number; parsers: number };
  results: Array<{ tenantId: string; tenantName: string; error?: string; rules: { imported: string[]; skipped: string[]; renamed: unknown[]; replaced?: string[] }; parsers: { imported: string[]; skipped: string[]; renamed: unknown[]; replaced?: string[] } }>;
}

const RULE_PAGE = 200;

/** What the signature banner says — also rendered on its own by the gate. */
export function PackSignatureNotice({ v }: { v: Verification }) {
  if (v.trusted) {
    return (
      <p className="flex items-start gap-2 rounded border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-sm" data-testid="pack-signature" data-trust="trusted">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
        <span>Signed by <strong>{v.own ? "this server" : v.signerLabel}</strong> (key {v.keyId}) and unchanged since it was exported.</span>
      </p>
    );
  }
  return (
    <p className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm" data-testid="pack-signature" data-trust={v.signed ? "untrusted" : "unsigned"}>
      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
      <span>
        {v.signed
          ? <>Signed by a key this tenant has not marked as trusted (key <strong>{v.keyId}</strong>). The file is unchanged since that key signed it — but nothing here says whose key it is.</>
          : <>This pack is <strong>not signed</strong>. Its contents match its own digest, which shows it is complete — not who made it.</>}
        {" "}Review what it contains before importing.
      </span>
    </p>
  );
}

function ExportTab({ onDone }: { onDone: () => void }) {
  const { toast } = useToast();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [ruleQuery, setRuleQuery] = useState("");
  const [debounced, setDebounced] = useState("");
  const [parserQuery, setParserQuery] = useState("");
  const [rules, setRules] = useState<Set<string>>(new Set());
  const [parsers, setParsers] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  useEffect(() => { const t = setTimeout(() => setDebounced(ruleQuery.trim()), 250); return () => clearTimeout(t); }, [ruleQuery]);

  const ruleUrl = (offset: number, limit: number) => {
    const qs = new URLSearchParams({ limit: String(limit), offset: String(offset), origin: "own", sort: "name", order: "asc" });
    if (debounced) qs.set("search", debounced);
    return `/api/siem/correlation-rules?${qs.toString()}`;
  };
  const { data: ruleResp, isFetching: rulesLoading } = useQuery<{ rules: RuleRow[]; total: number }>({
    queryKey: ["/api/siem/correlation-rules", "pack-export", debounced],
    queryFn: () => apiJson(ruleUrl(0, RULE_PAGE)),
    placeholderData: (prev) => prev,
  });
  const { data: parserRows = [] } = useQuery<ParserRow[]>({ queryKey: ["/api/custom-parsers"] });

  const ruleOptions: TenantChoice[] = (ruleResp?.rules ?? []).map((r) => ({ id: r.id, name: r.name, hint: [r.severity ?? r.outputSeverity, r.isEnabled === false ? "disabled" : ""].filter(Boolean).join(" · ") || undefined }));
  // Only this tenant's own parsers: a platform-global or inherited one is not this tenant's to hand on.
  const parserOptions: TenantChoice[] = (Array.isArray(parserRows) ? parserRows : []).filter((p) => p.tenantId && !p.inherited).map((p) => ({ id: p.id, name: p.name, hint: p.isEnabled === false ? "disabled" : undefined }));

  const selectAllMatchingRules = async () => {
    const total = ruleResp?.total ?? 0;
    const next = new Set(rules);
    try {
      for (let offset = 0; offset < total; offset += 500) {
        const page = await apiJson<{ rules: RuleRow[] }>(ruleUrl(offset, 500));
        for (const r of page.rules) next.add(r.id);
        if (page.rules.length === 0) break;
      }
      setRules(next);
    } catch (e: any) {
      toast({ title: "Could not select every matching rule", description: e?.message ?? "The rule list did not load.", variant: "destructive" });
    }
  };

  const download = async () => {
    setBusy(true);
    try {
      const pack = await apiJson<{ name: string; rules: unknown[]; parsers: unknown[] }>("/api/content-packs/export", "POST", { name: name.trim(), description: description.trim(), ruleIds: [...rules], parserIds: [...parsers] });
      const url = URL.createObjectURL(new Blob([JSON.stringify(pack, null, 2)], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `${name.trim().replace(/[^A-Za-z0-9._-]+/g, "-").slice(0, 80) || "content-pack"}.exsiem-pack.json`;
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(url);
      toast({ title: "Pack exported", description: `${pack.rules.length} rule(s) and ${pack.parsers.length} parser(s), signed by this server.` });
      onDone();
    } catch (e: any) {
      toast({ title: "Export failed", description: e?.message ?? "The pack could not be exported.", variant: "destructive" });
    } finally { setBusy(false); }
  };

  const nothing = rules.size + parsers.size === 0;
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <Label htmlFor="pack-name">Pack name</Label>
          <Input id="pack-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={200} placeholder="Ransomware detections — Q4" data-testid="input-pack-name" />
        </div>
        <div>
          <Label htmlFor="pack-description">What it is for (optional)</Label>
          <Textarea id="pack-description" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={4000} rows={1} className="min-h-9" data-testid="input-pack-description" />
        </div>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <div className="min-w-0" data-testid="pack-export-rules">
          <p className="mb-1 flex items-center gap-2 text-sm font-medium">Detection rules {rulesLoading && <Loader2 className="h-3.5 w-3.5 animate-spin text-muted-foreground" />}</p>
          <TenantPickerBody noun="rule" label="Rules to export" options={ruleOptions} selected={rules} onChange={setRules}
            query={ruleQuery} onQuery={setRuleQuery} prefiltered total={ruleResp?.total ?? 0} onSelectAll={() => { void selectAllMatchingRules(); }} />
        </div>
        <div className="min-w-0" data-testid="pack-export-parsers">
          <p className="mb-1 text-sm font-medium">Custom parsers</p>
          <TenantPickerBody noun="parser" label="Parsers to export" options={parserOptions} selected={parsers} onChange={setParsers} query={parserQuery} onQuery={setParserQuery} />
        </div>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="min-w-0 flex-1 basis-60 text-xs text-muted-foreground">
          The file carries the logic only — no tenant, author, counters or hierarchy settings — and is signed by this server.
        </p>
        <Button onClick={() => { void download(); }} disabled={busy || nothing || !name.trim()} data-testid="button-export-pack">
          {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <FileDown className="mr-2 h-4 w-4" />}
          Export {rules.size} rule{rules.size === 1 ? "" : "s"}, {parsers.size} parser{parsers.size === 1 ? "" : "s"}
        </Button>
      </div>
    </div>
  );
}

function ImportTab({ onImported }: { onImported: () => void }) {
  const { toast } = useToast();
  const fileRef = useRef<HTMLInputElement>(null);
  const [pack, setPack] = useState<unknown>(null);
  const [fileName, setFileName] = useState("");
  const [readError, setReadError] = useState("");
  const [targets, setTargets] = useState<Set<string>>(new Set());
  const [targetQuery, setTargetQuery] = useState("");
  const [enable, setEnable] = useState(false);
  // What happens to an item whose name the tenant already has.
  const [conflict, setConflict] = useState<"skip" | "rename" | "replace">("skip");
  const [signerLabel, setSignerLabel] = useState("");
  const { isAdmin, isSuperAdmin } = useRole();
  const qc = useQueryClient();
  const [accept, setAccept] = useState(false);
  const [result, setResult] = useState<ImportResult | null>(null);

  const { data: targetResp } = useQuery<{ targets: Target[] }>({ queryKey: ["/api/content-packs/targets"], staleTime: 60_000 });
  const allTargets = useMemo(() => targetResp?.targets ?? [], [targetResp]);
  // The tenant you are in is ticked to begin with; the rest are yours to add.
  useEffect(() => { if (targets.size === 0) { const cur = allTargets.find((t) => t.current); if (cur) setTargets(new Set([cur.id])); } }, [allTargets]); // only when the list arrives: a tenant the user un-ticks stays un-ticked
  const targetOptions: TenantChoice[] = allTargets.map((t) => ({ id: t.id, name: t.name, path: t.path, hint: t.current ? "this tenant" : undefined }));
  const targetIds = useMemo(() => [...targets].sort(), [targets]);

  const { data: preview, error: previewError, isFetching: previewing } = useQuery<Preview>({
    queryKey: ["/api/content-packs/preview", fileName, targetIds],
    queryFn: () => apiJson("/api/content-packs/preview", "POST", { pack, targets: targetIds }),
    enabled: !!pack && targetIds.length > 0,
    retry: false,
    staleTime: 0,
  });

  // "Update the existing one" is offered for a trusted pack only. Choosing it and
  // then loading a different, untrusted pack must not leave it chosen.
  const packTrusted = preview?.verification.trusted === true;
  useEffect(() => { if (preview && !packTrusted && conflict === "replace") setConflict("skip"); }, [preview, packTrusted, conflict]);

  const trust = useMutation({
    mutationFn: (scope: "tenant" | "platform") => apiJson("/api/content-packs/trusted-signers", "POST", { publicKey: (pack as any)?.signature?.publicKey, label: signerLabel.trim(), scope }),
    onSuccess: (_r, scope) => { toast({ title: "Signer trusted", description: scope === "platform" ? "Every tenant on this server now trusts packs it signs." : "This tenant now trusts packs it signs." }); void qc.invalidateQueries({ queryKey: ["/api/content-packs/preview"] }); },
    onError: (e: any) => toast({ title: "Signer not trusted", description: e?.message ?? "The signer was not added.", variant: "destructive" }),
  });

  const importer = useMutation({
    mutationFn: () => apiJson<ImportResult>("/api/content-packs/import", "POST", { pack, targets: targetIds, enable, onConflict: conflict, acceptUnverified: accept }),
    onSuccess: (r) => { setResult(r); onImported(); toast({ title: "Pack imported", description: `${r.imported.rules} rule(s) and ${r.imported.parsers} parser(s) into ${r.imported.tenants} tenant(s)${r.enabled ? "" : " — disabled, ready for review"}.` }); },
    onError: (e: any) => toast({ title: "Import failed", description: e?.message ?? "The pack was not imported.", variant: "destructive" }),
  });

  const onFile = async (f: File | undefined) => {
    setResult(null); setPack(null); setReadError(""); setAccept(false);
    if (!f) return;
    setFileName(`${f.name}:${f.size}:${f.lastModified}`);
    try { setPack(JSON.parse(await f.text())); } catch { setReadError("That file is not JSON — choose a .exsiem-pack.json file exported from ExSIEM."); }
  };

  const conflicts = (preview?.targets ?? []).reduce((n, t) => n + t.conflicts.rules.length + t.conflicts.parsers.length, 0);
  const importable = preview ? preview.summary.rules.ok + preview.summary.parsers.ok : 0;
  const blocked = !preview || importable === 0 || (preview.needsAcceptUnverified && !accept) || importer.isPending;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <input ref={fileRef} type="file" accept=".json,application/json" className="hidden" onChange={(e) => { void onFile(e.target.files?.[0]); }} data-testid="input-pack-file" />
        <Button variant="outline" onClick={() => fileRef.current?.click()} data-testid="button-choose-pack"><FileUp className="mr-2 h-4 w-4" />Choose a pack file…</Button>
        {pack !== null && preview && <span className="truncate text-sm"><strong>{preview.pack.name}</strong>{preview.pack.description ? ` — ${preview.pack.description}` : ""}</span>}
        {previewing && <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />}
      </div>
      {readError && <p className="text-sm text-destructive" data-testid="pack-read-error">{readError}</p>}
      {previewError && <p className="flex items-start gap-2 rounded border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive" data-testid="pack-refused"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />{(previewError as Error).message}</p>}

      {pack !== null && (
        <div className="grid gap-4 md:grid-cols-2">
          <div className="min-w-0" data-testid="pack-import-targets">
            <p className="mb-1 text-sm font-medium">Import into</p>
            <TenantPickerBody label="Tenants to import into" options={targetOptions} selected={targets} onChange={setTargets} query={targetQuery} onQuery={setTargetQuery} />
          </div>
          <div className="min-w-0 space-y-3">
            {preview && (
              <>
                <PackSignatureNotice v={preview.verification} />
                {preview.verification.signed && !preview.verification.trusted && isAdmin && (
                  <div className="space-y-2 rounded border border-border p-2 text-sm" data-testid="pack-trust-signer">
                    <Label htmlFor="pack-signer-label">Know whose key this is? Name the signer to trust it</Label>
                    <Input id="pack-signer-label" value={signerLabel} onChange={(e) => setSignerLabel(e.target.value)} maxLength={120} placeholder="e.g. Our content team" data-testid="input-pack-signer-label" />
                    <div className="flex flex-wrap gap-2">
                      <Button type="button" size="sm" variant="outline" disabled={!signerLabel.trim() || trust.isPending} onClick={() => trust.mutate("tenant")} data-testid="button-trust-signer-tenant">Trust for this tenant</Button>
                      {isSuperAdmin && (
                        <Button type="button" size="sm" variant="outline" disabled={!signerLabel.trim() || trust.isPending} onClick={() => trust.mutate("platform")} data-testid="button-trust-signer-platform">Trust for every tenant</Button>
                      )}
                    </div>
                  </div>
                )}
                <p className="text-sm" data-testid="pack-summary">
                  <strong>{preview.summary.rules.ok}</strong> of {preview.summary.rules.total} rule(s) and <strong>{preview.summary.parsers.ok}</strong> of {preview.summary.parsers.total} parser(s) can be imported
                  {conflicts > 0 ? <> · <strong>{conflicts}</strong> name(s) already exist across the chosen tenant(s)</> : null}.
                </p>
                {preview.summary.refused.length > 0 && (
                  <div className="max-h-32 overflow-y-auto rounded border border-border p-2 text-xs" data-testid="pack-refused-items">
                    <p className="mb-1 font-medium">Not importable — the editor would refuse these too:</p>
                    {preview.summary.refused.map((r, i) => <p key={`${r.kind}-${i}`} className="truncate" title={r.reason}><span className="text-muted-foreground">{r.kind}</span> {r.name} — {r.reason}</p>)}
                  </div>
                )}
                <label className="flex items-start gap-2 text-sm"><Checkbox checked={enable} onCheckedChange={(v) => setEnable(v === true)} data-testid="check-pack-enable" className="mt-0.5" /><span>Enable on import <span className="block text-xs text-muted-foreground">Off: everything arrives disabled, to review first.</span></span></label>
                <div className="space-y-1 text-sm" data-testid="pack-conflict-choice">
                  <p>When a name already exists in a tenant</p>
                  <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="When a name already exists">
                    {([["skip", "Leave the existing one"], ["rename", "Import beside it, as “… (imported)”"], ["replace", "Update the existing one"]] as const).map(([value, label]) => (
                      <Button key={value} type="button" size="sm" role="radio" aria-checked={conflict === value} variant={conflict === value ? "default" : "outline"}
                        disabled={value === "replace" && !preview.verification.trusted} onClick={() => setConflict(value)} data-testid={`pack-conflict-${value}`}>{label}</Button>
                    ))}
                  </div>
                  <p className="text-xs text-muted-foreground" data-testid="pack-conflict-help">
                    {conflict === "replace"
                      ? "The existing rule or parser is updated in place. It keeps its history and whether it is switched on; a rule's previous version stays in its version history."
                      : preview.verification.trusted ? "Updating is offered because this pack's signer is trusted." : "Updating existing items needs a pack from a trusted signer."}
                  </p>
                </div>
                {preview.needsAcceptUnverified && (
                  <label className="flex items-start gap-2 text-sm"><Checkbox checked={accept} onCheckedChange={(v) => setAccept(v === true)} data-testid="check-pack-accept" className="mt-0.5" /><span>I have reviewed this pack and want to import it without a trusted signature</span></label>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {result && (
        <div className="rounded border border-border p-3 text-sm" data-testid="pack-import-result">
          <p className="flex items-center gap-2 font-medium"><CheckCircle2 className="h-4 w-4 text-emerald-600" />Imported {result.imported.rules} rule(s) and {result.imported.parsers} parser(s) into {result.imported.tenants} tenant(s){result.enabled ? "" : " — disabled"}{(result.replaced?.rules ?? 0) + (result.replaced?.parsers ?? 0) > 0 ? `; updated ${result.replaced?.rules ?? 0} existing rule(s) and ${result.replaced?.parsers ?? 0} parser(s)` : ""}.</p>
          <div className="mt-2 max-h-40 space-y-0.5 overflow-y-auto text-xs">
            {result.results.map((r) => (
              <p key={r.tenantId} className={r.error ? "text-destructive" : ""}>
                <strong>{r.tenantName}</strong>: {r.error ?? `${r.rules.imported.length} rule(s), ${r.parsers.imported.length} parser(s) imported; ${r.rules.skipped.length + r.parsers.skipped.length} skipped (already there); ${r.rules.renamed.length + r.parsers.renamed.length} renamed; ${(r.rules.replaced?.length ?? 0) + (r.parsers.replaced?.length ?? 0)} updated`}
              </p>
            ))}
          </div>
        </div>
      )}

      {pack !== null && (
        <div className="flex justify-end">
          <Button onClick={() => importer.mutate()} disabled={blocked} data-testid="button-import-pack">
            {importer.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <FileUp className="mr-2 h-4 w-4" />}
            Import into {targets.size} tenant{targets.size === 1 ? "" : "s"}
          </Button>
        </div>
      )}
    </div>
  );
}

export function ContentPackDialog({ open, onOpenChange, initialTab = "import" }: { open: boolean; onOpenChange: (open: boolean) => void; initialTab?: "import" | "export" }) {
  const queryClient = useQueryClient();
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["/api/siem/correlation-rules"] });
    void queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers"] });
    void queryClient.invalidateQueries({ queryKey: ["/api/custom-parsers/stats"] });
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] w-[calc(100vw-1rem)] max-w-4xl overflow-y-auto overflow-x-hidden" data-testid="content-pack-dialog">
        <DialogHeader>
          <DialogTitle>Share rules and parsers</DialogTitle>
          <DialogDescription>
            A content pack is one signed file of detection rules and custom parsers — for another tenant, another server, or another team. To keep every tenant below this one on the same rule, mark the rule “applies to child tenants” instead: that is one rule, not a copy.
          </DialogDescription>
        </DialogHeader>
        <Tabs defaultValue={initialTab} key={initialTab}>
          <TabsList>
            <TabsTrigger value="import" data-testid="tab-pack-import">Import a pack</TabsTrigger>
            <TabsTrigger value="export" data-testid="tab-pack-export">Export a pack</TabsTrigger>
          </TabsList>
          <TabsContent value="import"><ImportTab onImported={refresh} /></TabsContent>
          <TabsContent value="export"><ExportTab onDone={() => onOpenChange(false)} /></TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}
