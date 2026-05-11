import { useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Search, Play, Clock, HelpCircle, Terminal, Table, BarChart3,
  ChevronRight, Loader2, AlertTriangle, Zap, BookOpen, Copy, X
} from "lucide-react";

interface ExQLResult {
  success: boolean;
  query: string;
  rows: any[];
  totalCount: number;
  executionMs: number;
  columns: string[];
  aggregation?: { groupBy: string; values: Record<string, number> };
  error?: string;
}

export default function ExQLExplorer() {
  const [query, setQuery] = useState("");
  const [result, setResult] = useState<ExQLResult | null>(null);
  const [history, setHistory] = useState<string[]>([]);
  const [showHelp, setShowHelp] = useState(false);
  const { toast } = useToast();

  const { data: syntax } = useQuery<any>({
    queryKey: ["/api/exql/syntax"],
  });

  const executeMutation = useMutation({
    mutationFn: async (q: string) => {
      return apiJson<ExQLResult>("/api/exql/execute", "POST", { query: q });
    },
    onSuccess: (data) => {
      setResult(data);
      if (data.success && !history.includes(query)) {
        setHistory(prev => [query, ...prev].slice(0, 20));
      }
    },
    onError: (error: any) => {
      toast({ title: "Query Failed", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const handleExecute = () => {
    const q = query.trim();
    if (!q) return;
    executeMutation.mutate(q);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      handleExecute();
    }
  };

  const severityColor = (level: string) => {
    switch (level) {
      case "critical": case "error": return "text-red-600 bg-red-50 dark:bg-red-950";
      case "high": case "warn": return "text-orange-600 bg-orange-50 dark:bg-orange-950";
      case "medium": case "info": return "text-blue-600 bg-blue-50 dark:bg-blue-950";
      default: return "text-gray-600 bg-gray-50 dark:bg-gray-900";
    }
  };

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      <SIEMNavigation title="ExQL Query Explorer" />

      <div className="container mx-auto py-6 px-4 space-y-4">
        {/* Query Input */}
        <Card>
          <CardContent className="pt-4 pb-3">
            <div className="flex items-start gap-3">
              <Terminal className="h-5 w-5 text-emerald-600 mt-2.5 shrink-0" />
              <div className="flex-1 space-y-2">
                <Textarea
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  onKeyDown={handleKeyDown}
                  placeholder='source=firewall level=error last 24h | top 10 sourceIp'
                  className="font-mono text-sm min-h-[60px] resize-none border-emerald-200 focus:border-emerald-500 dark:border-emerald-800"
                  rows={2}
                />
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <span>Ctrl+Enter to run</span>
                    <span>•</span>
                    <button onClick={() => setShowHelp(!showHelp)} className="flex items-center gap-1 hover:text-emerald-600">
                      <HelpCircle className="h-3 w-3" />
                      {showHelp ? "Hide" : "Show"} syntax help
                    </button>
                  </div>
                  <Button
                    onClick={handleExecute}
                    disabled={executeMutation.isPending || !query.trim()}
                    className="bg-emerald-600 hover:bg-emerald-700"
                    size="sm"
                  >
                    {executeMutation.isPending ? (
                      <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Running...</>
                    ) : (
                      <><Play className="h-4 w-4 mr-1" /> Run Query</>
                    )}
                  </Button>
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Syntax Help */}
        {showHelp && syntax && (
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-base flex items-center gap-2">
                  <BookOpen className="h-4 w-4" /> ExQL Syntax Reference
                </CardTitle>
                <Button variant="ghost" size="sm" onClick={() => setShowHelp(false)}><X className="h-4 w-4" /></Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <div>
                <p className="text-sm font-medium mb-2">Example Queries</p>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {syntax.examples?.map((ex: any, i: number) => (
                    <button
                      key={i}
                      onClick={() => setQuery(ex.query)}
                      className="text-left p-2 rounded border hover:bg-emerald-50 dark:hover:bg-emerald-950 transition-colors"
                    >
                      <code className="text-xs font-mono text-emerald-700 dark:text-emerald-300">{ex.query}</code>
                      <p className="text-xs text-muted-foreground mt-0.5">{ex.description}</p>
                    </button>
                  ))}
                </div>
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-sm font-medium mb-2">Pipes</p>
                  <div className="space-y-1">
                    {syntax.pipes?.map((p: any) => (
                      <div key={p.name} className="text-xs">
                        <code className="font-mono text-emerald-700 dark:text-emerald-300">{p.syntax}</code>
                        <span className="text-muted-foreground ml-2">— {p.description}</span>
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <p className="text-sm font-medium mb-2">Shortcuts</p>
                  <div className="space-y-1">
                    {syntax.shortcuts?.map((s: any) => (
                      <div key={s.shortcut} className="text-xs">
                        <code className="font-mono text-emerald-700 dark:text-emerald-300">{s.shortcut}</code>
                        <span className="text-muted-foreground ml-2">— {s.description}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Results */}
        {result && (
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-base flex items-center gap-2">
                  {result.success ? (
                    <><Zap className="h-4 w-4 text-emerald-600" /> {result.totalCount.toLocaleString()} results</>
                  ) : (
                    <><AlertTriangle className="h-4 w-4 text-red-600" /> Query Error</>
                  )}
                </CardTitle>
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Clock className="h-3 w-3" /> {result.executionMs}ms
                  {result.columns.length > 0 && <span>• {result.columns.length} columns</span>}
                </div>
              </div>
            </CardHeader>
            <CardContent>
              {result.error ? (
                <div className="p-3 rounded bg-red-50 dark:bg-red-950 text-red-700 dark:text-red-300 text-sm font-mono">
                  {result.error}
                </div>
              ) : result.aggregation ? (
                /* Aggregation results — bar chart style */
                <div className="space-y-2">
                  <p className="text-sm text-muted-foreground">Grouped by: <strong>{result.aggregation.groupBy}</strong></p>
                  <div className="space-y-1">
                    {Object.entries(result.aggregation.values).slice(0, 25).map(([key, count]) => {
                      const maxCount = Math.max(...Object.values(result.aggregation!.values));
                      const pct = (count / maxCount) * 100;
                      return (
                        <div key={key} className="flex items-center gap-2 text-sm">
                          <span className="w-40 truncate font-mono text-xs">{key || "(empty)"}</span>
                          <div className="flex-1 bg-gray-100 dark:bg-gray-800 rounded h-5 overflow-hidden">
                            <div className="h-full bg-emerald-500 rounded" style={{ width: `${pct}%` }} />
                          </div>
                          <span className="w-16 text-right font-mono text-xs">{count.toLocaleString()}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : (
                /* Table results */
                <div className="overflow-x-auto max-h-[500px] overflow-y-auto">
                  <table className="w-full text-xs">
                    <thead className="sticky top-0 bg-gray-50 dark:bg-gray-900">
                      <tr>
                        {result.columns.slice(0, 12).map(col => (
                          <th key={col} className="text-left p-2 font-medium text-muted-foreground border-b">
                            {col}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {result.rows.slice(0, 200).map((row, i) => (
                        <tr key={i} className="border-b border-gray-100 dark:border-gray-800 hover:bg-gray-50 dark:hover:bg-gray-800">
                          {result.columns.slice(0, 12).map(col => {
                            const val = (row as any)[col];
                            const display = val === null || val === undefined ? "—"
                              : typeof val === "object" ? JSON.stringify(val).substring(0, 100)
                              : String(val).substring(0, 200);
                            const isLevel = col === "level" || col === "severity";
                            return (
                              <td key={col} className="p-2 font-mono whitespace-nowrap">
                                {isLevel ? (
                                  <Badge variant="outline" className={`text-[10px] ${severityColor(display)}`}>{display}</Badge>
                                ) : display}
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {result.rows.length >= 200 && (
                    <p className="text-center text-xs text-muted-foreground py-2">Showing 200 of {result.totalCount.toLocaleString()} results. Refine your query for more.</p>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* Query History */}
        {history.length > 0 && (
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm flex items-center gap-2">
                <Clock className="h-4 w-4" /> Recent Queries
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-1">
                {history.map((h, i) => (
                  <button
                    key={i}
                    onClick={() => { setQuery(h); executeMutation.mutate(h); }}
                    className="w-full text-left p-1.5 rounded text-xs font-mono hover:bg-emerald-50 dark:hover:bg-emerald-950 flex items-center gap-2"
                  >
                    <ChevronRight className="h-3 w-3 text-emerald-600 shrink-0" />
                    <span className="truncate">{h}</span>
                  </button>
                ))}
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
