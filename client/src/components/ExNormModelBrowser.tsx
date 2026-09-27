/**
 * The ExNorm model, browsable: every data model, its fields, and every
 * spelling each field answers to — plus a box that takes any spelling and
 * says what the running search engine makes of it.
 *
 * The model itself is imported from shared/exnorm.ts, the same module the
 * server engines read, so the page can never list a spelling the engine does
 * not know. The resolver box is the one thing that asks the server
 * (GET /api/exnorm/resolve): the answer there is the ExQL engine's own
 * resolution, which also covers legacy aliases and catalogued dotted paths
 * the model does not define, so what it shows is what a query will do.
 *
 * #StumpIndustriesLLC;)
 */
import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Check, Copy, Search, Layers, Database, Wand2 } from "lucide-react";
import { copyText } from "@/lib/copyText";
import {
  EXNORM_MODELS, EXNORM_FIELDS, EXNORM_NAME, EXNORM_VERSION,
  exnormCounts, exnormFieldsOf, exnormTarget, foldFieldSpelling,
  type ExNormField,
} from "@shared/exnorm";

interface ResolveAnswer {
  input: string;
  resolved: boolean;
  knownToExQL: boolean;
  field: (ExNormField & { target: { kind: "column"; column: string } | { kind: "np"; path: string }; canonicalSpelling: boolean }) | null;
  exql: string | null;
  example: string | null;
}

/** A field matches a filter when any of its spellings, its label or its model does. */
function fieldMatches(field: ExNormField, needle: string): boolean {
  if (!needle) return true;
  const n = foldFieldSpelling(needle);
  if (!n) return true;
  if (foldFieldSpelling(field.label).includes(n)) return true;
  return [field.name, field.short, ...field.aliases].some((s) => foldFieldSpelling(s).includes(n));
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      variant="ghost"
      size="sm"
      className="h-6 w-6 p-0 text-muted-foreground hover:text-foreground"
      aria-label={label}
      onClick={() => {
        void copyText(text).then((done) => {
          if (!done) return;
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        });
      }}
    >
      {copied ? <Check className="h-3 w-3 text-green-400" /> : <Copy className="h-3 w-3" />}
    </Button>
  );
}

function StorageBadge({ field }: { field: ExNormField }) {
  const t = exnormTarget(field);
  return t.kind === "column" ? (
    <Badge variant="outline" className="text-xs border-blue-500/30 text-blue-400" title="Stored in a typed, indexed column of security_logs">
      column · {t.column}
    </Badge>
  ) : (
    <Badge variant="outline" className="text-xs border-purple-500/30 text-purple-400" title="Stored at this path in the normalized (ECS) document">
      normalized · np.{t.path}
    </Badge>
  );
}

function FieldRow({ field }: { field: ExNormField }) {
  return (
    <div
      className="p-3 rounded-lg bg-muted/40 border border-border"
      data-testid={`exnorm-field-${field.name}`}
    >
      <div className="flex flex-wrap items-center gap-2 mb-1">
        <code className="text-primary font-mono text-sm bg-muted px-2 py-0.5 rounded">{field.short}</code>
        <CopyButton text={field.short} label={`Copy short name ${field.short}`} />
        <span className="text-foreground/80 text-sm">{field.label}</span>
        <code className="font-mono text-xs text-muted-foreground">{field.name}</code>
        <Badge variant="secondary" className="text-xs">{field.type}</Badge>
        <StorageBadge field={field} />
        {field.cim && (
          <Badge variant="outline" className="text-xs border-amber-500/30 text-amber-400" title="Splunk CIM field name">
            CIM · {field.cim}
          </Badge>
        )}
      </div>
      <p className="text-xs text-muted-foreground mb-2">{field.description}</p>
      {field.aliases.length > 0 && (
        <div className="flex flex-wrap gap-1" aria-label={`Other spellings of ${field.short}`}>
          {field.aliases.map((a) => (
            <code key={a} className="font-mono text-[11px] text-muted-foreground bg-background border border-border rounded px-1.5 py-0.5">
              {a}
            </code>
          ))}
        </div>
      )}
      {field.ingest && (
        <p className="text-[11px] text-muted-foreground mt-2">
          Read at ingest from {field.ingest.length} raw keys, first present wins:{" "}
          <span className="font-mono">{field.ingest.slice(0, 6).join(", ")}{field.ingest.length > 6 ? ", …" : ""}</span>
        </p>
      )}
    </div>
  );
}

export function ExNormModelBrowser() {
  const [filter, setFilter] = useState("");
  const [probe, setProbe] = useState("");
  const [asked, setAsked] = useState("");
  const counts = useMemo(() => exnormCounts(), []);

  const { data: answer, isFetching, isError } = useQuery<ResolveAnswer>({
    queryKey: [`/api/exnorm/resolve?field=${encodeURIComponent(asked)}`],
    enabled: asked.length > 0,
  });

  const visibleModels = useMemo(
    () => EXNORM_MODELS.map((m) => ({ model: m, fields: exnormFieldsOf(m.id).filter((x) => fieldMatches(x, filter)) }))
      .filter((m) => m.fields.length > 0),
    [filter],
  );
  const visibleFieldCount = useMemo(
    () => new Set(visibleModels.flatMap((m) => m.fields.map((x) => x.name))).size,
    [visibleModels],
  );

  return (
    <div className="space-y-6" data-testid="exnorm-model-browser">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card className="bg-card border-border">
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-muted-foreground text-sm">Data models</p>
              <p className="text-2xl font-bold text-foreground" data-testid="exnorm-count-models">{counts.models}</p>
            </div>
            <Layers className="h-8 w-8 text-blue-400" />
          </CardContent>
        </Card>
        <Card className="bg-card border-border">
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-muted-foreground text-sm">Normalized fields</p>
              <p className="text-2xl font-bold text-foreground" data-testid="exnorm-count-fields">{counts.fields}</p>
            </div>
            <Database className="h-8 w-8 text-purple-400" />
          </CardContent>
        </Card>
        <Card className="bg-card border-border">
          <CardContent className="p-4 flex items-center justify-between">
            <div>
              <p className="text-muted-foreground text-sm">Spellings that resolve</p>
              <p className="text-2xl font-bold text-foreground" data-testid="exnorm-count-spellings">{counts.spellings}</p>
            </div>
            <Wand2 className="h-8 w-8 text-green-400" />
          </CardContent>
        </Card>
      </div>

      <Card className="bg-card border-border">
        <CardHeader className="pb-3">
          <CardTitle className="text-foreground text-base">What does a spelling mean?</CardTitle>
          <CardDescription>
            Type a field name the way a vendor, Splunk, or a teammate spells it — <code>ip_src</code>, <code>SourceAddress</code>,{" "}
            <code>dest_port</code>, <code>cmdline</code>, <code>EventID</code> — and see the {EXNORM_NAME} field it means and the exact
            column or path ExQL runs it against.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form
            className="flex gap-2"
            onSubmit={(e) => { e.preventDefault(); setAsked(probe.trim()); }}
          >
            <Input
              value={probe}
              onChange={(e) => setProbe(e.target.value)}
              placeholder="ip_src"
              aria-label="Field spelling to resolve"
              className="font-mono"
              data-testid="input-exnorm-resolve"
            />
            <Button type="submit" variant="outline" disabled={!probe.trim() || isFetching} data-testid="btn-exnorm-resolve">
              <Search className="h-4 w-4 mr-2" />
              Resolve
            </Button>
          </form>
          {asked && isError && (
            <p className="mt-3 text-sm text-red-500" data-testid="exnorm-resolve-error">Could not ask the server what <code>{asked}</code> means.</p>
          )}
          {asked && answer && !isError && (
            <div className="mt-3 text-sm space-y-1" data-testid="exnorm-resolve-answer">
              {answer.field ? (
                <>
                  <p className="text-foreground">
                    <code className="font-mono">{answer.input}</code> means <strong>{answer.field.label}</strong>{" "}
                    (<code className="font-mono">{answer.field.name}</code>, short name <code className="font-mono">{answer.field.short}</code>)
                    {" "}in the <em>{EXNORM_MODELS.find((m) => m.id === answer.field!.models[0])?.name ?? answer.field.models[0]}</em> model.
                  </p>
                  <p className="text-muted-foreground">
                    ExQL runs it against{" "}
                    <code className="font-mono">{answer.exql}</code>
                    {answer.field.target.kind === "column" && !answer.field.canonicalSpelling
                      ? " — a typed, indexed column."
                      : " — a path in the normalized document."}
                  </p>
                  {answer.example && (
                    <p className="text-muted-foreground flex items-center gap-2">
                      Try: <code className="font-mono text-primary">{answer.example}</code>
                      <CopyButton text={answer.example} label="Copy example query" />
                    </p>
                  )}
                </>
              ) : answer.knownToExQL ? (
                <p className="text-foreground">
                  <code className="font-mono">{answer.input}</code> is not in the {EXNORM_NAME} model, but ExQL knows it: it runs against{" "}
                  <code className="font-mono">{answer.exql}</code>.
                </p>
              ) : (
                <p className="text-amber-500">
                  <code className="font-mono">{answer.input}</code> is not a field ExQL knows. A positive filter on it matches nothing (it fails closed).
                  Search the model below for the spelling you mean, or query the raw document with <code className="font-mono">rp.&lt;key&gt;</code>.
                </p>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      <Card className="bg-card border-border">
        <CardContent className="p-4">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder="Filter fields by any spelling, label or model…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              className="pl-10"
              aria-label="Filter normalized fields"
              data-testid="input-exnorm-filter"
            />
          </div>
          <p className="text-xs text-muted-foreground mt-2" data-testid="exnorm-filter-summary">
            {visibleFieldCount} of {EXNORM_FIELDS.length} fields · {EXNORM_NAME} {EXNORM_VERSION} · a field that belongs to several models is listed under each.
          </p>
        </CardContent>
      </Card>

      {visibleModels.length === 0 ? (
        <Card className="bg-card border-border">
          <CardContent className="p-12 text-center">
            <Layers className="h-12 w-12 text-muted-foreground/60 mx-auto mb-4" />
            <h3 className="text-lg font-medium text-foreground mb-2">No field answers to that spelling</h3>
            <p className="text-muted-foreground">
              Nothing in the model matches <code className="font-mono">{filter}</code>. Try the resolver above — ExQL may still know it as a legacy alias or a catalogued path.
            </p>
          </CardContent>
        </Card>
      ) : (
        visibleModels.map(({ model, fields }) => (
          <Card key={model.id} className="bg-card border-border" data-testid={`exnorm-model-${model.id}`}>
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-foreground">
                <span className="p-2 rounded-lg border bg-blue-500/10 text-blue-500 border-blue-500/20"><Layers className="h-4 w-4" /></span>
                {model.name}
                <Badge variant="secondary" className="ml-2">{fields.length}</Badge>
                {model.cim && (
                  <Badge variant="outline" className="text-xs border-amber-500/30 text-amber-400" title="The Splunk CIM data model this corresponds to">
                    CIM · {model.cim}
                  </Badge>
                )}
              </CardTitle>
              <CardDescription>{model.description}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid gap-3">
                {fields.map((x) => <FieldRow key={x.name} field={x} />)}
              </div>
            </CardContent>
          </Card>
        ))
      )}
    </div>
  );
}

export default ExNormModelBrowser;
