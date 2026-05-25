import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { FileText, Loader2, CheckCircle2 } from "lucide-react";
import { useToast } from "@/hooks/use-toast";

interface ExecutiveReportButtonProps {
  className?: string;
}

export function ExecutiveReportButton({ className }: ExecutiveReportButtonProps) {
  const [open, setOpen] = useState(false);
  const [periodDays, setPeriodDays] = useState<7 | 30>(7);
  const [secondsTaken, setSecondsTaken] = useState<number | null>(null);
  const { toast } = useToast();

  const generateMutation = useMutation({
    mutationFn: async (days: 7 | 30) => {
      const startTime = Date.now();

      const res = await fetch("/api/reports/executive", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ periodDays: days }),
        credentials: "include",
      });

      if (!res.ok) {
        let msg = res.statusText;
        try {
          const json = await res.json();
          msg = json.message || json.error || msg;
        } catch {
          /* ignore */
        }
        throw new Error(msg);
      }

      const blob = await res.blob();
      const elapsed = Math.round((Date.now() - startTime) / 1000);
      return { blob, elapsed };
    },
    onSuccess: ({ blob, elapsed }) => {
      // Trigger download
      const url = URL.createObjectURL(blob);
      const dateStr = new Date().toISOString().slice(0, 10);
      const a = document.createElement("a");
      a.href = url;
      a.download = `security-report-${dateStr}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      setSecondsTaken(elapsed);
      toast({
        title: "Report downloaded",
        description: `Security report generated in ${elapsed}s.`,
      });
    },
    onError: (err: Error) => {
      toast({
        title: "Report generation failed",
        description: err.message || "Please try again.",
        variant: "destructive",
      });
    },
  });

  function handleGenerate() {
    setSecondsTaken(null);
    generateMutation.mutate(periodDays);
  }

  function handleOpenChange(v: boolean) {
    setOpen(v);
    if (!v) {
      setSecondsTaken(null);
      generateMutation.reset();
    }
  }

  return (
    <>
      <Button
        className={className}
        onClick={() => { setOpen(true); setSecondsTaken(null); generateMutation.reset(); }}
        variant="default"
      >
        <FileText className="h-4 w-4 mr-2" />
        Generate Report
      </Button>

      <Dialog open={open} onOpenChange={handleOpenChange}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <FileText className="h-5 w-5 text-blue-500" />
              Executive Security Report
            </DialogTitle>
          </DialogHeader>

          <div className="space-y-5 py-2">
            {/* Period selector */}
            <div>
              <p className="text-sm font-medium mb-2 text-gray-700 dark:text-gray-300">
                Reporting Period
              </p>
              <div className="flex gap-3">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="radio"
                    name="period"
                    value="7"
                    checked={periodDays === 7}
                    onChange={() => setPeriodDays(7)}
                    className="accent-blue-600"
                  />
                  <span className="text-sm text-gray-700 dark:text-gray-300">
                    Last 7 days
                  </span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="radio"
                    name="period"
                    value="30"
                    checked={periodDays === 30}
                    onChange={() => setPeriodDays(30)}
                    className="accent-blue-600"
                  />
                  <span className="text-sm text-gray-700 dark:text-gray-300">
                    Last 30 days
                  </span>
                </label>
              </div>
            </div>

            {/* Info */}
            <p className="text-xs text-gray-500 dark:text-gray-400">
              The report includes an AI-written executive narrative, key security
              metrics, top threat categories, and actionable recommendations.
            </p>

            {/* Success message */}
            {secondsTaken !== null && (
              <div className="flex items-center gap-2 text-green-600 dark:text-green-400 text-sm">
                <CheckCircle2 className="h-4 w-4" />
                Report generated in {secondsTaken}s — download started.
              </div>
            )}

            {/* Generate button */}
            <Button
              className="w-full"
              onClick={handleGenerate}
              disabled={generateMutation.isPending}
            >
              {generateMutation.isPending ? (
                <>
                  <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  Generating…
                </>
              ) : (
                <>
                  <FileText className="h-4 w-4 mr-2" />
                  Generate &amp; Download
                </>
              )}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
