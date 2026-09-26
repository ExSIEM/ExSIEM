import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Label } from "@/components/ui/label";
import { Download, FileText, FileSpreadsheet } from "lucide-react";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { ToastAction } from "@/components/ui/toast";
import type { Report } from "@shared/schema";

export default function ReportGenerator() {
  const [reportType, setReportType] = useState("cost_analysis");
  const [dateRange, setDateRange] = useState("30days");
  // Server /api/reports/generate supports csv and json only (no bundled PDF/Excel
  // renderer — it silently coerced pdf/excel to csv, so the user got a .csv after
  // picking "PDF"). Advertise only the formats the server actually produces.
  const [format, setFormat] = useState("csv");
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: reports = [] } = useQuery<Report[]>({
    queryKey: ["/api/reports"],
    select: (data) => data.slice(0, 5), // Limit to 5 recent reports
  });

  const generateReportMutation = useMutation({
    mutationFn: async (data: { type: string; dateRange: string; format: string }) => {
      const response = await apiRequest('/api/reports/generate', 'POST', data);
      return response.json();
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/reports'] });
      toast({
        title: "Report generated successfully",
        description: "Your report is ready for download.",
        action: data?.downloadUrl ? (
          <ToastAction altText="Download report" onClick={() => window.open(data.downloadUrl, "_blank", "noopener")}>Download</ToastAction>
        ) : undefined,
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to generate report",
        description: error.message || "Please try again later.",
        variant: "destructive",
      });
    },
  });

  const handleGenerateReport = () => {
    generateReportMutation.mutate({
      type: reportType,
      dateRange: dateRange,
      format: format,
    });
  };

  const formatDate = (date: Date) => {
    const now = new Date();
    const ts = new Date(date).getTime();
    if (isNaN(ts)) return "—";
    const diffInDays = Math.floor((now.getTime() - ts) / (1000 * 60 * 60 * 24));
    
    if (diffInDays === 0) return "Today";
    if (diffInDays === 1) return "1 day ago";
    if (diffInDays < 7) return `${diffInDays} days ago`;
    if (diffInDays < 14) return "1 week ago";
    return `${Math.floor(diffInDays / 7)} weeks ago`;
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Generate Reports</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="space-y-4">
          <div>
            <Label className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Report Type</Label>
            <Select value={reportType} onValueChange={setReportType}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="cost_analysis">Cost Analysis Summary</SelectItem>
                <SelectItem value="ai_insights">AI Insights Report</SelectItem>
                <SelectItem value="process_optimization">Process Optimization</SelectItem>
                <SelectItem value="custom">Custom Report</SelectItem>
              </SelectContent>
            </Select>
          </div>
          
          <div>
            <Label className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Date Range</Label>
            <Select value={dateRange} onValueChange={setDateRange}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="30days">Last 30 days</SelectItem>
                <SelectItem value="90days">Last 90 days</SelectItem>
                <SelectItem value="6months">Last 6 months</SelectItem>
                <SelectItem value="custom">Custom range</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div>
            <Label className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Export Format</Label>
            <div className="grid grid-cols-2 gap-2">
              <Button
                variant={format === "csv" ? "default" : "outline"}
                size="sm"
                onClick={() => setFormat("csv")}
                className="flex items-center justify-center"
              >
                <FileSpreadsheet className="w-4 h-4 mr-2 text-green-500" />
                CSV
              </Button>
              <Button
                variant={format === "json" ? "default" : "outline"}
                size="sm"
                onClick={() => setFormat("json")}
                className="flex items-center justify-center"
              >
                <FileText className="w-4 h-4 mr-2 text-blue-500" />
                JSON
              </Button>
            </div>
          </div>

          <Button 
            onClick={handleGenerateReport}
            disabled={generateReportMutation.isPending}
            className="w-full"
          >
            {generateReportMutation.isPending ? (
              <div className="animate-spin w-4 h-4 border-2 border-white border-t-transparent rounded-full mr-2" />
            ) : (
              <Download className="w-4 h-4 mr-2" />
            )}
            Generate Report
          </Button>

          <div className="border-t pt-4">
            <h4 className="text-sm font-medium text-gray-900 dark:text-gray-100 mb-2">Recent Reports</h4>
            <div className="space-y-2">
              {reports.map((report) => (
                <div key={report.id} className="flex items-center justify-between p-2 hover:bg-gray-50 rounded">
                  <div>
                    <p className="text-sm text-gray-900 dark:text-gray-100">{report.title}</p>
                    <p className="text-xs text-gray-500 dark:text-gray-400">{formatDate(report.generatedAt!)}</p>
                  </div>
                  <Button variant="ghost" size="sm" asChild>
                    <a href={report.downloadUrl || '#'} target="_blank" rel="noopener noreferrer" aria-label="Download report" title="Download report">
                      <Download className="w-4 h-4" />
                    </a>
                  </Button>
                </div>
              ))}
              
              {reports.length === 0 && (
                <p className="text-sm text-gray-500 dark:text-gray-400 text-center py-4">No reports generated yet</p>
              )}
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
