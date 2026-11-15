/**
 * Reference Sets — the analyst's tuning primitive, as a first-class page.
 *
 * A reference set is a named list of values. Correlation rules test a field
 * against it with `in_referenceset` / `not_in_referenceset`, ExQL with the same
 * operators, and this page is where the list is maintained: the rule stays
 * put and the list moves. Until now the only surface was a metadata card on
 * the IOC page with no way to see or change a set's VALUES, so the operator
 * existed and the thing it tested could not be edited from the product.
 *
 * Honesty about propagation: the correlation engine reads sets from a per-node
 * cache that is rebuilt on an interval and refreshed by nothing else, so the
 * page says exactly how long a change takes to reach rules, using the same
 * constant the engine uses (REFERENCE_SET_LIMITS.cacheRefreshMs). ExQL reads
 * the set live and is not subject to that delay.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "wouter";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { RoleGuard, ContentDevOnly } from "@/components/RoleGuard";
import { EmbeddableBody, EmbeddableHeader } from "@/components/layout/Embeddable";
import { REFERENCE_SET_LIMITS, REFERENCE_SET_CATEGORIES, splitReferenceSetValues } from "@shared/referenceSets";
import { parseCsvRecords } from "@shared/csvRecords";
import {
  ListChecks, Plus, Search, Trash2, Edit, Upload, ClipboardPaste, Loader2, Zap, Clock, X, ChevronLeft, ChevronRight,
} from "lucide-react";
import { formatDateTime, formatNumber } from "@/lib/clock";

interface RefSetRow {
  id: string;
  name: string;
  description?: string | null;
  category: string;
  tags?: string[] | null;
  createdAt?: string;
  updatedAt?: string;
  entryCount: number;
  usedByRules: number;
}

interface RefSetEntry {
  id: string;
  value: string;
  createdAt?: string;
}

interface UsageResponse {
  referenceSetId: string;
  name: string;
  rules: Array<{ id: string; name: string; isEnabled: boolean }>;
}

const ENTRY_PAGE = 200;
const CACHE_SECONDS = Math.round(REFERENCE_SET_LIMITS.cacheRefreshMs / 1000);

/** Header cells a one-column CSV export tends to carry; skipped when they lead the file. */
const CSV_HEADER_WORDS = new Set(["value", "values", "entry", "entries", "member", "indicator", "ip", "ip_address", "address",
  "host", "hostname", "user", "username", "domain", "hash", "url", "email", "name"]);

const fmtDate = (v?: string | null): string => formatDateTime(v);

/** `embedded` — rendered as the Reference Sets tab of IOC Management (client/src/pages/ioc-management.tsx). */
export default function ReferenceSetsPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [editing, setEditing] = useState<RefSetRow | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState<{ name: string; description: string; category: string; tags: string }>({ name: "", description: "", category: "custom", tags: "" });
  const [deleting, setDeleting] = useState<RefSetRow | null>(null);
  const [showPaste, setShowPaste] = useState(false);
  const [pasteText, setPasteText] = useState("");
  const [singleValue, setSingleValue] = useState("");
  const [search, setSearch] = useState("");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(0);
  const [bulkBusy, setBulkBusy] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const t = setTimeout(() => { setQ(search.trim()); setPage(0); }, 300);
    return () => clearTimeout(t);
  }, [search]);

  // ── Sets ──
  const { data: sets = [], isLoading: setsLoading, isError: setsError } = useQuery<RefSetRow[]>({
    queryKey: ["/api/reference-sets"],
    queryFn: () => apiJson<RefSetRow[]>("/api/reference-sets"),
  });
  const selected = useMemo(() => sets.find((s) => s.id === selectedId) ?? null, [sets, selectedId]);
  useEffect(() => {
    if (!selectedId && sets.length > 0) setSelectedId(sets[0].id);
    if (selectedId && sets.length > 0 && !sets.some((s) => s.id === selectedId)) setSelectedId(sets[0].id);
  }, [sets, selectedId]);

  // ── Entries of the selected set (server-side search + paging; total from X-Total-Count) ──
  const entriesKey = ["/api/reference-sets", selectedId, "entries", q, page] as const;
  const { data: entriesResp, isFetching: entriesFetching } = useQuery<{ entries: RefSetEntry[]; total: number }>({
    queryKey: entriesKey,
    enabled: !!selectedId,
    queryFn: async () => {
      const qs = new URLSearchParams({ limit: String(ENTRY_PAGE), offset: String(page * ENTRY_PAGE) });
      if (q) qs.set("q", q);
      const res = await apiRequest(`/api/reference-sets/${selectedId}/entries?${qs.toString()}`, "GET");
      const entries = (await res.json()) as RefSetEntry[];
      const total = Number(res.headers.get("X-Total-Count") ?? entries.length);
      return { entries: Array.isArray(entries) ? entries : [], total: Number.isFinite(total) ? total : entries.length };
    },
    placeholderData: (prev) => prev,
  });
  const entries = entriesResp?.entries ?? [];
  const entryTotal = entriesResp?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(entryTotal / ENTRY_PAGE));

  const { data: usage } = useQuery<UsageResponse>({
    queryKey: ["/api/reference-sets", selectedId, "usage"],
    enabled: !!selectedId,
    queryFn: () => apiJson<UsageResponse>(`/api/reference-sets/${selectedId}/usage`),
  });

  const invalidateAll = () => {
    queryClient.invalidateQueries({ queryKey: ["/api/reference-sets"] });
  };

  // ── Mutations ──
  const saveSet = useMutation({
    mutationFn: async (payload: { id?: string; name: string; description: string; category: string; tags: string[] }) => {
      if (payload.id) {
        const { id, ...body } = payload;
        return apiJson<RefSetRow>(`/api/reference-sets/${id}`, "PATCH", body);
      }
      return apiJson<RefSetRow>("/api/reference-sets", "POST", payload);
    },
    onSuccess: (row, vars) => {
      invalidateAll();
      setShowForm(false);
      setEditing(null);
      if (!vars.id && row?.id) setSelectedId(row.id);
      toast({ title: vars.id ? "Reference set updated" : "Reference set created", description: row?.name });
    },
    onError: (e: any) => toast({ title: "Could not save reference set", description: e?.message || "Operation failed", variant: "destructive" }),
  });

  const deleteSet = useMutation({
    mutationFn: (id: string) => apiJson<{ deleted: boolean; rulesReferencing: Array<{ id: string; name: string }> }>(`/api/reference-sets/${id}`, "DELETE"),
    onSuccess: (r) => {
      invalidateAll();
      setDeleting(null);
      const n = r?.rulesReferencing?.length ?? 0;
      toast({
        title: "Reference set deleted",
        description: n > 0
          ? `${n} correlation rule${n === 1 ? "" : "s"} still name it: in_referenceset now matches nothing and not_in_referenceset matches everything until those rules are edited.`
          : undefined,
        variant: n > 0 ? "destructive" : undefined,
      });
    },
    onError: (e: any) => toast({ title: "Could not delete reference set", description: e?.message || "Operation failed", variant: "destructive" }),
  });

  const removeEntry = useMutation({
    mutationFn: (value: string) => apiJson<{ removed: boolean }>(`/api/reference-sets/${selectedId}/entries`, "DELETE", { value }),
    onSuccess: () => {
      invalidateAll();
      toast({ title: "Value removed", description: `Rules see the change within ${CACHE_SECONDS} s.` });
    },
    onError: (e: any) => toast({ title: "Could not remove value", description: e?.message || "Operation failed", variant: "destructive" }),
  });

  /**
   * Add many values: chunked to the server's per-request bound and sent in
   * order, so a 30,000-line paste is three requests rather than one refusal.
   * The per-set cap is checked client-side first so the analyst hears about it
   * before the first chunk lands, and again by the server on every chunk.
   */
  async function addValues(values: string[], what: string) {
    if (!selected) return;
    if (values.length === 0) { toast({ title: "Nothing to add", description: "No non-empty values found.", variant: "destructive" }); return; }
    const cap = REFERENCE_SET_LIMITS.entriesPerSet;
    if (selected.entryCount + values.length > cap) {
      toast({ title: "Too many values for one set", description: `This set holds ${formatNumber(selected.entryCount)} values; adding ${formatNumber(values.length)} would exceed the cap of ${formatNumber(cap)}.`, variant: "destructive" });
      return;
    }
    setBulkBusy(what);
    let added = 0, sent = 0;
    try {
      for (let i = 0; i < values.length; i += REFERENCE_SET_LIMITS.entriesPerRequest) {
        const chunk = values.slice(i, i + REFERENCE_SET_LIMITS.entriesPerRequest);
        const r = await apiJson<{ added: number }>(`/api/reference-sets/${selected.id}/entries`, "POST", { values: chunk });
        added += Number(r?.added ?? 0);
        sent += chunk.length;
      }
      const skipped = sent - added;
      toast({
        title: `Added ${formatNumber(added)} value${added === 1 ? "" : "s"}`,
        description: `${skipped > 0 ? `${formatNumber(skipped)} already present. ` : ""}Correlation rules see the change within ${CACHE_SECONDS} s; ExQL sees it now.`,
      });
      setPasteText("");
      setShowPaste(false);
      setSingleValue("");
      invalidateAll();
    } catch (e: any) {
      toast({ title: `Stopped after ${formatNumber(added)} added`, description: e?.message || "Operation failed", variant: "destructive" });
      invalidateAll();
    } finally {
      setBulkBusy(null);
    }
  }

  async function onCsvChosen(ev: React.ChangeEvent<HTMLInputElement>) {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (!file) return;
    if (file.size > REFERENCE_SET_LIMITS.uploadBytes) {
      toast({ title: "File too large", description: `Uploads are parsed in the browser and capped at ${Math.round(REFERENCE_SET_LIMITS.uploadBytes / 1024)} KiB; split the file or paste in batches.`, variant: "destructive" });
      return;
    }
    const text = await file.text();
    const parsed = parseCsvRecords(text);
    if (parsed.error) { toast({ title: "Could not parse CSV", description: parsed.error, variant: "destructive" }); return; }
    // First column of every record; a leading header cell like "value"/"ip" is skipped.
    let firstCol = parsed.records.map((r) => r[0] ?? "");
    if (firstCol.length > 0 && CSV_HEADER_WORDS.has(firstCol[0].trim().toLowerCase())) firstCol = firstCol.slice(1);
    await addValues(splitReferenceSetValues(firstCol.join("\n")), "csv");
  }

  const openCreate = () => {
    setEditing(null);
    setForm({ name: "", description: "", category: "custom", tags: "" });
    setShowForm(true);
  };
  const openEdit = (s: RefSetRow) => {
    setEditing(s);
    setForm({ name: s.name, description: s.description ?? "", category: s.category || "custom", tags: (s.tags ?? []).join(", ") });
    setShowForm(true);
  };
  const submitForm = () => {
    const name = form.name.trim();
    if (!name) { toast({ title: "Name required", variant: "destructive" }); return; }
    saveSet.mutate({
      id: editing?.id,
      name,
      description: form.description.trim(),
      category: form.category || "custom",
      tags: form.tags.split(",").map((t) => t.trim()).filter(Boolean),
    });
  };

  const pasteValues = useMemo(() => splitReferenceSetValues(pasteText), [pasteText]);

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <EmbeddableHeader embedded={embedded} title="Reference Sets" icon={ListChecks} />
      <EmbeddableBody embedded={embedded}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold text-foreground" data-testid="page-title">Reference Sets</h1>
            <p className="text-sm text-muted-foreground max-w-3xl">
              Named lists of values that rules and searches test membership against. A correlation rule uses
              <code className="mx-1 rounded bg-muted px-1 py-0.5 text-xs">in_referenceset</code>/
              <code className="mx-1 rounded bg-muted px-1 py-0.5 text-xs">not_in_referenceset</code>
              with a set name; ExQL uses the same operators (<code className="rounded bg-muted px-1 py-0.5 text-xs">sourceIp in_referenceset "Known scanners"</code>).
              Tune by editing the list, not the rule.
            </p>
          </div>
          <ContentDevOnly>
            <Button onClick={openCreate} data-testid="btn-create-reference-set">
              <Plus className="h-4 w-4 mr-2" />
              New Reference Set
            </Button>
          </ContentDevOnly>
        </div>

        <div
          className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
          data-testid="cache-refresh-note"
        >
          <Clock className="h-4 w-4 mt-0.5 shrink-0" />
          <span>
            Changes to a set reach correlation rules within <strong>{CACHE_SECONDS} s</strong>: every detection node rebuilds its
            reference-set cache on that interval and nothing refreshes it sooner. ExQL reads sets live, so a search sees an edit immediately.
          </span>
        </div>

        {setsError && (
          <div className="rounded-lg border border-red-500/30 bg-red-900/20 p-4 text-red-400">Failed to load reference sets. Refresh the page.</div>
        )}

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-5">
          {/* ── Sets ── */}
          <Card className="lg:col-span-2">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Sets ({sets.length})</CardTitle>
              <CardDescription>Select a set to manage its values.</CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              {setsLoading ? (
                <div className="flex items-center gap-2 p-6 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</div>
              ) : sets.length === 0 ? (
                <div className="p-6 text-center text-sm text-muted-foreground">
                  <ListChecks className="mx-auto mb-2 h-8 w-8" />
                  No reference sets yet.
                  <ContentDevOnly>
                    <div className="mt-3"><Button size="sm" onClick={openCreate}><Plus className="h-3 w-3 mr-1" />Create one</Button></div>
                  </ContentDevOnly>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Name</TableHead>
                        <TableHead>Type</TableHead>
                        <TableHead className="text-right">Entries</TableHead>
                        <TableHead className="text-right">Rules</TableHead>
                        <TableHead>Updated</TableHead>
                        <TableHead className="w-20" />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {sets.map((s) => (
                        <TableRow
                          key={s.id}
                          className={`cursor-pointer ${s.id === selectedId ? "bg-muted/60" : ""}`}
                          onClick={() => { setSelectedId(s.id); setPage(0); }}
                          data-testid={`refset-row-${s.id}`}
                        >
                          <TableCell className="font-medium">
                            <div>{s.name}</div>
                            {s.description && <div className="text-xs text-muted-foreground line-clamp-1">{s.description}</div>}
                          </TableCell>
                          <TableCell><Badge variant="outline" className="text-xs">{s.category || "custom"}</Badge></TableCell>
                          <TableCell className="text-right tabular-nums">{formatNumber(s.entryCount)}</TableCell>
                          <TableCell className="text-right tabular-nums" title="Correlation rules that test this set">
                            {s.usedByRules > 0 ? <span className="inline-flex items-center gap-1"><Zap className="h-3 w-3 text-amber-500" />{s.usedByRules}</span> : <span className="text-muted-foreground">0</span>}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground whitespace-nowrap">{fmtDate(s.updatedAt)}</TableCell>
                          <TableCell>
                            <ContentDevOnly>
                              <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
                                <Button size="icon-sm" variant="ghost" onClick={() => openEdit(s)} aria-label={`Edit ${s.name}`} title="Edit"><Edit className="h-3.5 w-3.5" /></Button>
                                <Button size="icon-sm" variant="ghost" className="text-red-500 hover:text-red-600" onClick={() => setDeleting(s)} aria-label={`Delete ${s.name}`} title="Delete"><Trash2 className="h-3.5 w-3.5" /></Button>
                              </div>
                            </ContentDevOnly>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>

          {/* ── Entries ── */}
          <Card className="lg:col-span-3">
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <CardTitle className="text-base">
                    {selected ? <>Values in <span className="font-mono">{selected.name}</span></> : "Values"}
                  </CardTitle>
                  <CardDescription>
                    {selected
                      ? <>{formatNumber(entryTotal)} {q ? "matching" : "total"} · used by {usage?.rules.length ?? selected.usedByRules} rule{(usage?.rules.length ?? selected.usedByRules) === 1 ? "" : "s"} · cap {formatNumber(REFERENCE_SET_LIMITS.entriesPerSet)}</>
                      : "Select a set on the left."}
                  </CardDescription>
                </div>
                {selected && (
                  <ContentDevOnly>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button size="sm" variant="outline" onClick={() => setShowPaste(true)} disabled={!!bulkBusy} data-testid="btn-paste-values">
                        <ClipboardPaste className="h-3.5 w-3.5 mr-1" /> Paste many
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => fileRef.current?.click()} disabled={!!bulkBusy} data-testid="btn-upload-csv">
                        {bulkBusy === "csv" ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" /> : <Upload className="h-3.5 w-3.5 mr-1" />} Upload CSV
                      </Button>
                      <input ref={fileRef} type="file" accept=".csv,.txt,text/csv,text/plain" className="hidden" onChange={(ev) => { void onCsvChosen(ev); }} data-testid="input-csv-file" />
                    </div>
                  </ContentDevOnly>
                )}
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              {selected && (usage?.rules.length ?? 0) > 0 && (
                <div className="flex flex-wrap items-center gap-1 text-xs text-muted-foreground" data-testid="refset-usage">
                  <Zap className="h-3 w-3 text-amber-500" /> Tested by:
                  {usage!.rules.map((r) => (
                    <Link key={r.id} href="/correlation-rules" className="rounded border px-1.5 py-0.5 hover:bg-muted" title={r.isEnabled ? "enabled" : "disabled"}>
                      {r.name}{!r.isEnabled && <span className="ml-1 opacity-60">(off)</span>}
                    </Link>
                  ))}
                </div>
              )}

              {selected && (
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative flex-1 min-w-[12rem]">
                    <Search className="absolute left-2 top-2.5 h-4 w-4 text-muted-foreground" />
                    <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search values…" className="pl-8" data-testid="input-search-entries" />
                  </div>
                  <ContentDevOnly>
                    <form
                      className="flex items-center gap-2"
                      onSubmit={(e) => { e.preventDefault(); void addValues(splitReferenceSetValues(singleValue), "single"); }}
                    >
                      <Input value={singleValue} onChange={(e) => setSingleValue(e.target.value)} placeholder="Add a value" className="w-48 font-mono text-xs" maxLength={REFERENCE_SET_LIMITS.valueLength} data-testid="input-add-value" />
                      <Button type="submit" size="sm" disabled={!singleValue.trim() || !!bulkBusy} data-testid="btn-add-value">
                        {bulkBusy === "single" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
                      </Button>
                    </form>
                  </ContentDevOnly>
                </div>
              )}

              {!selected ? null : entries.length === 0 ? (
                <div className="py-8 text-center text-sm text-muted-foreground">
                  {entriesFetching ? <Loader2 className="mx-auto h-4 w-4 animate-spin" /> : q ? "No values match." : "This set is empty — a rule testing it matches nothing (in) or everything (not in)."}
                </div>
              ) : (
                <>
                  <div className="max-h-[28rem] overflow-y-auto rounded-md border">
                    <Table>
                      <TableBody>
                        {entries.map((e) => (
                          <TableRow key={e.id} data-testid={`entry-row-${e.id}`}>
                            <TableCell className="font-mono text-xs break-all">{e.value}</TableCell>
                            <TableCell className="w-36 text-xs text-muted-foreground whitespace-nowrap">{fmtDate(e.createdAt)}</TableCell>
                            <TableCell className="w-10 text-right">
                              <ContentDevOnly>
                                <Button size="icon-sm" variant="ghost" className="text-muted-foreground hover:text-red-500" onClick={() => removeEntry.mutate(e.value)} aria-label={`Remove ${e.value}`} title="Remove" data-testid={`btn-remove-entry-${e.id}`}>
                                  <X className="h-3.5 w-3.5" />
                                </Button>
                              </ContentDevOnly>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <span>
                      Showing {formatNumber((page * ENTRY_PAGE + 1))}–{formatNumber(Math.min((page + 1) * ENTRY_PAGE, entryTotal))} of {formatNumber(entryTotal)}
                    </span>
                    <div className="flex items-center gap-1">
                      <Button size="icon-sm" variant="ghost" disabled={page === 0} onClick={() => setPage((p) => Math.max(0, p - 1))} aria-label="Previous page"><ChevronLeft className="h-4 w-4" /></Button>
                      <span>{page + 1} / {pageCount}</span>
                      <Button size="icon-sm" variant="ghost" disabled={page + 1 >= pageCount} onClick={() => setPage((p) => p + 1)} aria-label="Next page"><ChevronRight className="h-4 w-4" /></Button>
                    </div>
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        </div>

        {/* ── Create / edit ── */}
        <Dialog open={showForm} onOpenChange={(o) => { setShowForm(o); if (!o) setEditing(null); }}>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle>{editing ? "Edit reference set" : "New reference set"}</DialogTitle>
              <DialogDescription>
                Rules and ExQL reference a set by its <strong>name</strong>{editing ? " — renaming it detaches every rule that uses the old name." : "."}
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3">
              <div className="space-y-1">
                <Label htmlFor="refset-name">Name</Label>
                <Input id="refset-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Known scanners" maxLength={200} data-testid="input-refset-name" />
              </div>
              <div className="space-y-1">
                <Label htmlFor="refset-description">Description</Label>
                <Textarea id="refset-description" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} rows={2} placeholder="What belongs in this list and who maintains it" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <Label>Type</Label>
                  <Select value={form.category} onValueChange={(v) => setForm({ ...form, category: v })}>
                    <SelectTrigger data-testid="select-refset-category"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {REFERENCE_SET_CATEGORIES.map((c) => <SelectItem key={c} value={c}>{c}</SelectItem>)}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="refset-tags">Tags (comma-separated)</Label>
                  <Input id="refset-tags" value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} placeholder="tuning, allowlist" />
                </div>
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setShowForm(false)}>Cancel</Button>
              <Button onClick={submitForm} disabled={saveSet.isPending} data-testid="btn-save-refset">
                {saveSet.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                {editing ? "Save" : "Create"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* ── Paste many ── */}
        <Dialog open={showPaste} onOpenChange={setShowPaste}>
          <DialogContent className="max-w-xl">
            <DialogHeader>
              <DialogTitle>Paste values into {selected?.name}</DialogTitle>
              <DialogDescription>
                One value per line (commas and semicolons also separate; <code>#</code> lines are ignored). Duplicates are skipped. Sent in batches of {formatNumber(REFERENCE_SET_LIMITS.entriesPerRequest)}.
              </DialogDescription>
            </DialogHeader>
            <Textarea
              value={pasteText}
              onChange={(e) => setPasteText(e.target.value.slice(0, REFERENCE_SET_LIMITS.uploadBytes))}
              rows={12}
              className="font-mono text-xs"
              placeholder={"203.0.113.9\n198.51.100.7\nscanner.example.net"}
              data-testid="textarea-paste-values"
            />
            <DialogFooter className="items-center">
              <span className="mr-auto text-xs text-muted-foreground">{formatNumber(pasteValues.length)} value{pasteValues.length === 1 ? "" : "s"}</span>
              <Button variant="outline" onClick={() => setShowPaste(false)}>Cancel</Button>
              <Button onClick={() => void addValues(pasteValues, "paste")} disabled={pasteValues.length === 0 || !!bulkBusy} data-testid="btn-submit-paste">
                {bulkBusy === "paste" ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Plus className="h-4 w-4 mr-2" />}
                Add {formatNumber(pasteValues.length)}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* ── Delete ── */}
        <AlertDialog open={!!deleting} onOpenChange={(o) => { if (!o) setDeleting(null); }}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete "{deleting?.name}"?</AlertDialogTitle>
              <AlertDialogDescription>
                Its {formatNumber(deleting?.entryCount)} value{deleting?.entryCount === 1 ? "" : "s"} go with it.
                {deleting && deleting.usedByRules > 0
                  ? ` ${deleting.usedByRules} correlation rule${deleting.usedByRules === 1 ? "" : "s"} test this set: after deletion, in_referenceset on it matches nothing and not_in_referenceset matches everything until those rules are edited.`
                  : " No correlation rule references it."}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction className="bg-red-600 hover:bg-red-700" onClick={() => deleting && deleteSet.mutate(deleting.id)} data-testid="btn-confirm-delete-refset">
                Delete
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </EmbeddableBody>
    </RoleGuard>
  );
}
