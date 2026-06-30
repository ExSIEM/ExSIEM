import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import {
  ClipboardCheck, Loader2, Download, CheckCircle, XCircle, AlertCircle, RefreshCw,
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { RoleGuard } from "@/components/RoleGuard";

type Framework = "SOC2" | "HIPAA" | "PCI_DSS" | "NIST_CSF" | "ISO27001";

interface ReportControl {
  controlId: string;
  description: string;
  status: "pass" | "fail" | "partial" | "not_applicable";
  evidence?: string;
}

interface ReportResult {
  framework: string;
  generatedAt: string;
  passedControls: number;
  totalControls: number;
  score: number;
  controls: ReportControl[];
}

const FRAMEWORKS: { id: Framework; label: string; description: string; color: string }[] = [
  {
    id: "SOC2",
    label: "SOC 2",
    description: "Trust Services Criteria for security, availability, and confidentiality",
    color: "bg-purple-500",
  },
  {
    id: "HIPAA",
    label: "HIPAA",
    description: "Health Insurance Portability and Accountability Act security safeguards",
    color: "bg-green-500",
  },
  {
    id: "PCI_DSS",
    label: "PCI-DSS",
    description: "Payment Card Industry Data Security Standard requirements",
    color: "bg-blue-500",
  },
  {
    id: "NIST_CSF",
    label: "NIST CSF",
    description: "NIST Cybersecurity Framework Identify/Protect/Detect/Respond/Recover",
    color: "bg-orange-500",
  },
  {
    id: "ISO27001",
    label: "ISO 27001",
    description: "International standard for information security management systems",
    color: "bg-red-500",
  },
];

function statusBadge(status: string) {
  switch (status) {
    case "pass":
      return <Badge className="bg-green-500 text-white gap-1"><CheckCircle className="h-3 w-3" />Pass</Badge>;
    case "fail":
      return <Badge className="bg-red-500 text-white gap-1"><XCircle className="h-3 w-3" />Fail</Badge>;
    case "partial":
      return <Badge className="bg-yellow-500 text-black gap-1"><AlertCircle className="h-3 w-3" />Partial</Badge>;
    default:
      return <Badge variant="secondary">N/A</Badge>;
  }
}

function downloadCsv(report: ReportResult) {
  const header = ["Control ID", "Description", "Status", "Evidence"];
  const rows = report.controls.map((c) => [
    c.controlId,
    `"${(c.description ?? "").replace(/"/g, '""')}"`,
    c.status,
    `"${(c.evidence ?? "").replace(/"/g, '""')}"`,
  ]);
  const csv = [header.join(","), ...rows.map((r) => r.join(","))].join("\n");
  const blob = new Blob([csv], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${report.framework}-compliance-report.csv`;
  a.click();
  URL.revokeObjectURL(url);
}

export default function Compliance() {
  const [selectedFramework, setSelectedFramework] = useState<Framework | null>(null);
  const [report, setReport] = useState<ReportResult | null>(null);
  const { toast } = useToast();

  const generateMutation = useMutation({
    mutationFn: (framework: Framework) =>
      apiJson<ReportResult>("/api/siem/compliance/report", "POST", {
        framework,
        format: "json",
      }),
    onSuccess: (data: ReportResult) => {
      setReport(data);
      toast({ title: "Report generated", description: `${data.framework} compliance report is ready.` });
    },
    onError: (e: any) => {
      toast({
        title: "Error",
        description: e?.message || "Failed to generate report.",
        variant: "destructive",
      });
    },
  });

  const scorePercent = report
    ? Math.round((report.passedControls / Math.max(report.totalControls, 1)) * 100)
    : 0;

  const scoreColor =
    scorePercent >= 80 ? "text-green-600" :
    scorePercent >= 60 ? "text-yellow-600" :
    "text-red-600";

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="Compliance Reports" icon={ClipboardCheck} />

        <div className="container mx-auto py-6 px-4 space-y-6">
          <div>
            <h2 className="text-2xl font-bold text-gray-900 dark:text-white">Compliance Reports</h2>
            <p className="text-sm text-gray-500 dark:text-gray-400">
              Generate compliance assessment reports for major security frameworks.
            </p>
          </div>

          {/* Framework selector */}
          <Card>
            <CardHeader>
              <CardTitle>Select Framework</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3">
                {FRAMEWORKS.map((fw) => (
                  <button
                    key={fw.id}
                    onClick={() => {
                      setSelectedFramework(fw.id);
                      setReport(null);
                    }}
                    className={[
                      "relative rounded-lg border-2 p-4 text-left transition-all",
                      selectedFramework === fw.id
                        ? "border-sky-500 bg-sky-50 dark:bg-sky-900/20"
                        : "border-gray-200 dark:border-gray-700 hover:border-gray-300 dark:hover:border-gray-600 bg-white dark:bg-gray-800",
                    ].join(" ")}
                  >
                    <div className={`inline-block rounded px-2 py-0.5 text-xs font-bold text-white mb-2 ${fw.color}`}>
                      {fw.label}
                    </div>
                    <p className="text-xs text-gray-600 dark:text-gray-400">{fw.description}</p>
                    {selectedFramework === fw.id && (
                      <span className="absolute top-2 right-2">
                        <CheckCircle className="h-4 w-4 text-sky-500" />
                      </span>
                    )}
                  </button>
                ))}
              </div>

              <div className="mt-4 flex items-center gap-3">
                <Button
                  onClick={() => selectedFramework && generateMutation.mutate(selectedFramework)}
                  disabled={!selectedFramework || generateMutation.isPending}
                >
                  {generateMutation.isPending
                    ? <><Loader2 className="h-4 w-4 mr-2 animate-spin" />Generating...</>
                    : <><ClipboardCheck className="h-4 w-4 mr-2" />Generate Report</>}
                </Button>
                {report && (
                  <Button
                    variant="outline"
                    onClick={() => {
                      setReport(null);
                      setSelectedFramework(null);
                    }}
                  >
                    <RefreshCw className="h-4 w-4 mr-2" />
                    Reset
                  </Button>
                )}
              </div>
            </CardContent>
          </Card>

          {/* Loading state */}
          {generateMutation.isPending && (
            <Card>
              <CardContent className="py-12 flex flex-col items-center gap-4">
                <Loader2 className="h-10 w-10 animate-spin text-sky-500" />
                <p className="text-sm text-gray-500 dark:text-gray-400">Generating compliance report. This may take a moment...</p>
              </CardContent>
            </Card>
          )}

          {/* Report results */}
          {report && !generateMutation.isPending && (
            <>
              {/* Score summary */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center justify-between">
                    <span>
                      {FRAMEWORKS.find((f) => f.id === report.framework)?.label ?? report.framework} Compliance Report
                    </span>
                    <Button variant="outline" size="sm" onClick={() => downloadCsv(report)}>
                      <Download className="h-4 w-4 mr-2" />
                      Export CSV
                    </Button>
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
                    <div className="text-center">
                      <p className={`text-4xl font-bold ${scoreColor}`}>{scorePercent}%</p>
                      <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Overall Score</p>
                    </div>
                    <div className="text-center">
                      <p className="text-4xl font-bold text-green-600">{report.passedControls}</p>
                      <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Passed</p>
                    </div>
                    <div className="text-center">
                      <p className="text-4xl font-bold text-red-600">
                        {report.controls.filter((c) => c.status === "fail").length}
                      </p>
                      <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Failed</p>
                    </div>
                    <div className="text-center">
                      <p className="text-4xl font-bold text-gray-600">{report.totalControls}</p>
                      <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Total Controls</p>
                    </div>
                  </div>
                  {report.generatedAt && !isNaN(new Date(report.generatedAt).getTime()) && (
                    <p className="text-xs text-gray-400">
                      Generated: {new Date(report.generatedAt).toLocaleString()}
                    </p>
                  )}
                </CardContent>
              </Card>

              {/* Controls table */}
              <Card>
                <CardHeader>
                  <CardTitle>Controls</CardTitle>
                </CardHeader>
                <CardContent>
                  {report.controls && report.controls.length > 0 ? (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead className="w-32">Control ID</TableHead>
                          <TableHead>Description</TableHead>
                          <TableHead className="w-28">Status</TableHead>
                          <TableHead>Evidence</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {report.controls.map((ctrl, i) => (
                          <TableRow key={ctrl.controlId ?? `ctrl-${i}`}>
                            <TableCell>
                              <code className="text-xs font-mono">{ctrl.controlId}</code>
                            </TableCell>
                            <TableCell className="text-sm">{ctrl.description}</TableCell>
                            <TableCell>{statusBadge(ctrl.status)}</TableCell>
                            <TableCell className="text-xs text-gray-500 dark:text-gray-400 max-w-xs truncate">
                              {ctrl.evidence ?? "—"}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  ) : (
                    <p className="text-sm text-gray-500 dark:text-gray-400 text-center py-6">No control data returned.</p>
                  )}
                </CardContent>
              </Card>
            </>
          )}
        </div>
      </div>
    </RoleGuard>
  );
}
