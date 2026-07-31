import { useState, useMemo } from "react";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { CheckCircle2, XCircle, FlaskConical, AlertTriangle } from "lucide-react";

// Mirrors realtimePipeline.ts rule evaluator exactly
const REDOS_CHECKS = [
  /(\+|\*|\{[0-9,]+\})[+*?]/,
  /\([^)]*(\+|\*)[^)]*\)(\+|\*|\?)/,
];

function safeRegex(pattern: string): RegExp | null {
  if (!pattern || pattern.length > 2000) return null;
  const cleaned = pattern.replace(/^\(\?[imsx]+\)/i, "");
  if (REDOS_CHECKS.some((c) => c.test(cleaned))) return null;
  try { return new RegExp(cleaned, "i"); } catch { return null; }
}

function evalCondition(log: Record<string, string>, cond: any): boolean {
  const raw = log[cond.field ?? "message"] ?? log.message;
  const val = String(raw ?? "");
  const lower = val.toLowerCase();
  const condLower = String(cond.value ?? "").toLowerCase();
  const asList = () => condLower.split(",").map((v) => v.trim()).filter(Boolean);
  // Mirror the server correlation matcher (server/realtimePipeline.ts
  // evaluateCondition) so a tested rule behaves exactly as it will in production.
  // An unknown operator FAILS CLOSED (never matches) — matching the engine — rather
  // than silently aliasing to `contains`, which would report misleading results.
  switch (cond.operator ?? "contains") {
    case "contains":          return lower.includes(condLower);
    case "not_contains":      return !lower.includes(condLower);
    case "equals":
    case "eq":                return val === (cond.value ?? "");
    case "not_equals":        return val !== (cond.value ?? "");
    case "starts_with":       return lower.startsWith(condLower);
    case "ends_with":         return lower.endsWith(condLower);
    case "regex":             return safeRegex(cond.value)?.test(val) ?? false;
    case "not_regex":         return !(safeRegex(cond.value)?.test(val) ?? false);
    case "gt":  { const a = Number(raw), b = Number(cond.value); return !isNaN(a) && !isNaN(b) && a > b; }
    case "lt":  { const a = Number(raw), b = Number(cond.value); return !isNaN(a) && !isNaN(b) && a < b; }
    case "gte": { const a = Number(raw), b = Number(cond.value); return !isNaN(a) && !isNaN(b) && a >= b; }
    case "lte": { const a = Number(raw), b = Number(cond.value); return !isNaN(a) && !isNaN(b) && a <= b; }
    case "in":                return asList().includes(lower);
    case "not_in":            return !asList().includes(lower);
    case "contains_any":      return asList().some((n) => lower.includes(n));
    case "not_contains_any":  return !asList().some((n) => lower.includes(n));
    case "exists":            return raw !== undefined && raw !== null && val !== "";
    case "not_exists":        return raw === undefined || raw === null || val === "";
    // in_referenceset / not_in_referenceset depend on server-side reference sets
    // that aren't available in this client-side tester — report no-match rather
    // than a wrong guess.
    default:                  return false;
  }
}

// Extract key=value pairs from a raw log line; full line is always "message"
function buildLog(rawLine: string): Record<string, string> {
  const log: Record<string, string> = { message: rawLine };
  const kv = /(\w+)=["']?([^"'\s,]+)["']?/g;
  let m: RegExpExecArray | null;
  while ((m = kv.exec(rawLine)) !== null) {
    log[m[1].toLowerCase()] = m[2];
  }
  return log;
}

interface Condition {
  field?: string;
  operator?: string;
  value?: string;
}

interface CondResult {
  cond: Condition;
  pass: boolean;
}

interface LineResult {
  line: string;
  condResults: CondResult[];
  overall: boolean;
  noConditions: boolean;
}

interface Props {
  rule: any;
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

export function RuleTesterDialog({ rule, open, onClose }: Props) {
  const [logInput, setLogInput] = useState("");
  const [tested, setTested] = useState(false);

  const conditions: Condition[] = useMemo(() => {
    // Prefer top-level conditions, fall back to ruleLogic.conditions
    if (Array.isArray(rule?.conditions) && rule.conditions.length > 0) return rule.conditions;
    if (Array.isArray(rule?.ruleLogic?.conditions) && rule.ruleLogic.conditions.length > 0) return rule.ruleLogic.conditions;
    return [];
  }, [rule]);

  const placeholder = useMemo(() => {
    const id = rule?.mitreAttackIds?.[0] ?? "";
    return EXAMPLE_PLACEHOLDERS[id] ??
      "Paste a raw log line here — e.g.:\nEventID=4625 TargetUserName=administrator FailureReason=bad password IpAddress=10.0.0.5\n\nYou can paste multiple lines; each is tested independently.";
  }, [rule]);

  const results: LineResult[] = useMemo(() => {
    if (!tested || !logInput.trim()) return [];
    return logInput.split("\n")
      .map(l => l.trim())
      .filter(Boolean)
      .map(line => {
        const log = buildLog(line);
        const condResults = conditions.map(cond => ({ cond, pass: evalCondition(log, cond) }));
        return {
          line,
          condResults,
          overall: condResults.length > 0 && condResults.every(r => r.pass),
          noConditions: condResults.length === 0,
        };
      });
  }, [tested, logInput, conditions]);

  const matchCount = results.filter(r => r.overall).length;

  function reset() {
    setLogInput("");
    setTested(false);
  }

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!o) { onClose(); reset(); } }}>
      <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FlaskConical className="h-5 w-5 text-blue-500" />
            Rule Tester — {rule?.name}
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-4">
          {/* Conditions summary */}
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

          {/* Log input */}
          <div>
            <Label htmlFor="log-input" className="mb-1.5 block">
              Raw log input <span className="text-gray-500 dark:text-gray-400 font-normal">(one line per test)</span>
            </Label>
            <Textarea
              id="log-input"
              value={logInput}
              onChange={(e) => { setLogInput(e.target.value); setTested(false); }}
              placeholder={placeholder}
              rows={5}
              className="font-mono text-sm"
            />
            <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
              <code>key=value</code> pairs are extracted as fields. The full line is always the <code>message</code> field.
            </p>
          </div>

          <div className="flex gap-2">
            <Button
              onClick={() => setTested(true)}
              disabled={!logInput.trim() || conditions.length === 0}
              className="flex-1"
            >
              <FlaskConical className="h-4 w-4 mr-2" />
              Run Test
            </Button>
            {tested && (
              <Button variant="outline" onClick={reset}>
                Clear
              </Button>
            )}
          </div>

          {/* Results */}
          {tested && results.length > 0 && (
            <div className="space-y-3 border-t pt-4">
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-medium">Results</h4>
                <Badge variant={matchCount === results.length ? "default" : matchCount > 0 ? "secondary" : "destructive"}>
                  {matchCount}/{results.length} matched
                </Badge>
              </div>
              {results.map((r, i) => (
                <div
                  key={`${r.line?.slice(0, 20) ?? i}-${i}`}
                  className={`rounded-lg border p-3 space-y-2 ${
                    r.overall
                      ? "border-green-300 bg-green-50 dark:bg-green-900/20 dark:border-green-800"
                      : "border-red-200 bg-red-50 dark:bg-red-900/20 dark:border-red-800"
                  }`}
                >
                  <div className="flex items-center gap-2">
                    {r.overall ? (
                      <CheckCircle2 className="h-4 w-4 text-green-600 shrink-0" />
                    ) : (
                      <XCircle className="h-4 w-4 text-red-500 shrink-0" />
                    )}
                    <Badge variant={r.overall ? "default" : "destructive"} className="text-xs shrink-0">
                      {r.overall ? "MATCH" : "NO MATCH"}
                    </Badge>
                    <span className="text-xs font-mono text-gray-600 dark:text-gray-400 truncate">{r.line}</span>
                  </div>
                  <div className="space-y-1 pl-6">
                    {r.condResults.map((cr, j) => (
                      <div key={j} className="flex items-start gap-2 text-xs">
                        {cr.pass ? (
                          <CheckCircle2 className="h-3 w-3 text-green-500 shrink-0 mt-0.5" />
                        ) : (
                          <XCircle className="h-3 w-3 text-red-400 shrink-0 mt-0.5" />
                        )}
                        <span className={cr.pass ? "text-green-700 dark:text-green-400" : "text-red-600 dark:text-red-400"}>
                          <span className="font-semibold">{cr.cond.field ?? "message"}</span>{" "}
                          <em>{cr.cond.operator ?? "contains"}</em>{" "}
                          <span className="font-mono">"{cr.cond.value}"</span>
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
