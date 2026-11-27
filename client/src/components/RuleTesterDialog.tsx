/**
 * Rule tester — the production engine's verdict on pasted lines.
 *
 * This dialog used to carry its own copy of the operator switch. It lower-cased
 * every parsed key, so a camelCase field from the picker (`eventId`,
 * `destinationIp`) never resolved; it fell back to the whole message when a
 * field was absent, so a condition on an empty field matched the line's text;
 * and it answered MATCH for `contains ""`, which the engine compiles to
 * never-match. A rule could pass here and never fire.
 *
 * Now every line is sent to POST /api/siem/correlation-rules/test, which runs
 * the production parser and normaliser over it and evaluates the rule with the
 * engine's compiled closure (server/ruleEvaluator.ts). The dialog accepts a
 * saved rule or the editor's unsaved body: the shape it sends is the shape the
 * engine compiles.
 */
import { RuleRetroLine, WhyNotPanel } from "@/components/AssuranceCards";
import { useState, useMemo } from "react";
import { useMutation } from "@tanstack/react-query";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { apiJson } from "@/lib/queryClient";
import { CheckCircle2, XCircle, FlaskConical, AlertTriangle, ChevronDown, ChevronRight } from "lucide-react";

interface Condition {
  field?: string;
  operator?: string;
  value?: string;
}

/** A saved rule row or the editor's unsaved body. */
export interface TestableRule {
  id?: string;
  name?: string;
  conditions?: Condition[];
  ruleLogic?: any;
  timeWindowMinutes?: number;
  mitreAttackIds?: string[];
}

interface ConditionVerdict { field: string; operator: string; value: string; pass: boolean }
interface LineResult {
  line: string | null;
  matched: boolean;
  conditions: ConditionVerdict[];
  parsed: null | {
    parserUsed: string | null;
    columns: Record<string, unknown>;
    normalized: Record<string, string>;
  };
}
interface TestResponse {
  rule: { name: string; threshold: number; timeWindowMinutes: number; groupBy: string | null; uniqueField: string | null };
  results: LineResult[];
  matched: number;
  note: string | null;
}

interface Props {
  rule: TestableRule | null;
  open: boolean;
  onClose: () => void;
}

const EXAMPLE_PLACEHOLDERS: Record<string, string> = {
  "T1110": "EventID=4625 TimeCreated=2025-05-04T09:00:05Z TargetUserName=administrator FailureReason=Unknown user name or bad password IpAddress=203.0.113.45",
  "T1003": "EventID=4688 NewProcessName=C:\\Windows\\Temp\\mimikatz.exe CommandLine=mimikatz sekurlsa::logonpasswords SubjectUserName=jdoe",
  "T1059.001": "EventID=4688 NewProcessName=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe CommandLine=powershell.exe -EncodedCommand JABjAG0AZAAgAD0AIAAnAHcAaABvAGEAbQBpACcA",
  "T1486": "alert: ransomware detected files encrypted wannacry ransom note dropped C:\\Users\\Public",
  "T1562.001": "antivirus defender disabled stopped service tamper endpoint protection",
};

/** Strip the editor-only `_key` and send exactly what the engine compiles. */
export function testableRuleBody(rule: TestableRule): Record<string, unknown> {
  const strip = (conds: any[] | undefined) => (conds ?? []).map(({ _key, ...c }: any) => c);
  const rl = rule.ruleLogic && typeof rule.ruleLogic === "object" ? rule.ruleLogic : {};
  return {
    id: rule.id ?? null,
    name: rule.name ?? null,
    conditions: strip(rule.conditions?.length ? rule.conditions : rl.conditions),
    ruleLogic: { ...rl, conditions: strip(rl.conditions) },
    timeWindowMinutes: rule.timeWindowMinutes ?? rl.timeWindow ?? null,
  };
}

export function RuleTesterDialog({ rule, open, onClose }: Props) {
  const [logInput, setLogInput] = useState("");
  const [result, setResult] = useState<TestResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);

  const conditions: Condition[] = useMemo(() => {
    if (Array.isArray(rule?.conditions) && rule!.conditions!.length > 0) return rule!.conditions!;
    if (Array.isArray(rule?.ruleLogic?.conditions) && rule!.ruleLogic.conditions.length > 0) return rule!.ruleLogic.conditions;
    return [];
  }, [rule]);

  const placeholder = useMemo(() => {
    const id = rule?.mitreAttackIds?.[0] ?? "";
    return EXAMPLE_PLACEHOLDERS[id] ??
      "Paste a raw log line here — e.g.:\nEventID=4625 TargetUserName=administrator FailureReason=bad password IpAddress=10.0.0.5\n\nYou can paste multiple lines; each is tested independently.";
  }, [rule]);

  const run = useMutation({
    mutationFn: async () => apiJson<TestResponse>("/api/siem/correlation-rules/test", "POST", {
      rule: testableRuleBody(rule!),
      lines: logInput.split("\n").map((l) => l.trim()).filter(Boolean).slice(0, 200),
    }),
    onSuccess: (data) => { setResult(data); setError(null); setExpanded(null); },
    onError: (e: any) => { setResult(null); setError(e?.message || "The test could not be run."); },
  });

  function reset() {
    setLogInput("");
    setResult(null);
    setError(null);
    setExpanded(null);
  }

  const results = result?.results ?? [];
  const matchCount = result?.matched ?? 0;

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!o) { onClose(); reset(); } }}>
      <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FlaskConical className="h-5 w-5 text-blue-500" />
            Rule Tester — {rule?.name || "unsaved rule"}
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-4">
          {/* A saved rule: what it would have done over the past two weeks, and
              why it did or did not fire on one stored event. */}
          {rule?.id && <RuleRetroLine ruleId={rule.id} />}
          {rule?.id && conditions.length > 0 && <WhyNotPanel ruleId={rule.id} />}
          {conditions.length === 0 ? (
            <div className="flex items-center gap-2 p-3 bg-amber-50 dark:bg-amber-900/20 rounded-lg border border-amber-200 dark:border-amber-800 text-sm text-amber-800 dark:text-amber-300">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              This rule has no conditions. Add conditions in the rule editor first.
            </div>
          ) : (
            <div>
              <h4 className="text-sm font-medium mb-2">Conditions ({conditions.length}) — all must match</h4>
              <div className="space-y-1">
                {conditions.map((c, i) => (
                  <div key={`${c.field ?? "msg"}-${c.operator ?? "c"}-${i}`} className="flex items-center gap-2 text-xs font-mono bg-gray-100 dark:bg-gray-800 px-3 py-1.5 rounded">
                    <span className="text-blue-600 dark:text-blue-400 font-semibold">{c.field ?? "message"}</span>
                    <span className="text-gray-500 dark:text-gray-400">{c.operator ?? "contains"}</span>
                    <span className="text-green-700 dark:text-green-400 truncate max-w-sm">"{c.value}"</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div>
            <Label htmlFor="log-input" className="mb-1.5 block">
              Raw log input <span className="text-gray-500 dark:text-gray-400 font-normal">(one line per test)</span>
            </Label>
            <Textarea
              id="log-input"
              value={logInput}
              onChange={(e) => { setLogInput(e.target.value); setResult(null); }}
              placeholder={placeholder}
              rows={5}
              className="font-mono text-sm"
            />
            <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
              Each line is parsed and normalised by the server exactly as it would be at ingest, then evaluated by the production rule engine — the verdict here is the verdict the engine gives.
            </p>
          </div>

          <div className="flex gap-2">
            <Button
              onClick={() => run.mutate()}
              disabled={!logInput.trim() || conditions.length === 0 || run.isPending}
              className="flex-1"
              data-testid="btn-run-rule-test"
            >
              <FlaskConical className="h-4 w-4 mr-2" />
              {run.isPending ? "Testing…" : "Run Test"}
            </Button>
            {(result || error) && (
              <Button variant="outline" onClick={reset}>
                Clear
              </Button>
            )}
          </div>

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 dark:bg-red-900/20 dark:border-red-800 p-3 text-sm text-red-700 dark:text-red-300" data-testid="rule-test-error">
              {error}
            </div>
          )}

          {result && results.length > 0 && (
            <div className="space-y-3 border-t pt-4">
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-medium">Results</h4>
                <Badge variant={matchCount === results.length ? "default" : matchCount > 0 ? "secondary" : "destructive"} data-testid="rule-test-summary">
                  {matchCount}/{results.length} matched
                </Badge>
              </div>
              {result.note && (
                <p className="text-xs text-muted-foreground" data-testid="rule-test-threshold-note">{result.note}</p>
              )}
              {results.map((r, i) => (
                <div
                  key={`${r.line?.slice(0, 20) ?? i}-${i}`}
                  className={`rounded-lg border p-3 space-y-2 ${
                    r.matched
                      ? "border-green-300 bg-green-50 dark:bg-green-900/20 dark:border-green-800"
                      : "border-red-200 bg-red-50 dark:bg-red-900/20 dark:border-red-800"
                  }`}
                  data-testid={`rule-test-line-${i}`}
                >
                  <div className="flex items-center gap-2">
                    {r.matched ? (
                      <CheckCircle2 className="h-4 w-4 text-green-600 shrink-0" />
                    ) : (
                      <XCircle className="h-4 w-4 text-red-500 shrink-0" />
                    )}
                    <Badge variant={r.matched ? "default" : "destructive"} className="text-xs shrink-0">
                      {r.matched ? "MATCH" : "NO MATCH"}
                    </Badge>
                    <span className="text-xs font-mono text-gray-600 dark:text-gray-400 truncate">{r.line}</span>
                  </div>
                  <div className="space-y-1 pl-6">
                    {r.conditions.map((cr, j) => (
                      <div key={j} className="flex items-start gap-2 text-xs">
                        {cr.pass ? (
                          <CheckCircle2 className="h-3 w-3 text-green-500 shrink-0 mt-0.5" />
                        ) : (
                          <XCircle className="h-3 w-3 text-red-400 shrink-0 mt-0.5" />
                        )}
                        <span className={cr.pass ? "text-green-700 dark:text-green-400" : "text-red-600 dark:text-red-400"}>
                          <span className="font-semibold">{cr.field}</span>{" "}
                          <em>{cr.operator}</em>{" "}
                          <span className="font-mono">"{cr.value}"</span>
                        </span>
                      </div>
                    ))}
                  </div>
                  {r.parsed && (
                    <div className="pl-6">
                      <button
                        type="button"
                        className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
                        onClick={() => setExpanded(expanded === i ? null : i)}
                        data-testid={`rule-test-fields-toggle-${i}`}
                      >
                        {expanded === i ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                        What the parser saw{r.parsed.parserUsed ? ` (${r.parsed.parserUsed})` : ""}
                      </button>
                      {expanded === i && (
                        <div className="mt-1 grid grid-cols-1 gap-0.5 text-[11px] font-mono text-muted-foreground max-h-48 overflow-y-auto" data-testid={`rule-test-fields-${i}`}>
                          {Object.entries(r.parsed.columns).filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => (
                            <div key={k}><span className="text-blue-600 dark:text-blue-400">{k}</span> = {String(v)}</div>
                          ))}
                          {Object.entries(r.parsed.normalized).map(([k, v]) => (
                            <div key={`n-${k}`}><span className="text-purple-600 dark:text-purple-400">{k}</span> = {v}</div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
