import { useState, useCallback } from "react";
import { useDropzone } from "react-dropzone";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useToast } from "@/hooks/use-toast";
import { Upload, FileText, AlertCircle, HelpCircle, Info, Download, ChevronDown, ChevronUp } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { tenantHeaders } from "@/lib/queryClient";

const SAMPLE_CSV = `timestamp,source_ip,destination_ip,action,severity,message
2024-01-15T10:30:00Z,192.168.1.100,10.0.0.5,BLOCKED,high,Suspicious outbound connection attempt
2024-01-15T10:31:15Z,10.0.0.25,192.168.1.50,ALLOWED,low,Normal HTTP traffic
2024-01-15T10:32:45Z,172.16.0.10,8.8.8.8,ALLOWED,info,DNS query`;

const SAMPLE_JSON = `{
  "logs": [
    {
      "timestamp": "2024-01-15T10:30:00Z",
      "source": "firewall",
      "event_type": "connection",
      "severity": "high",
      "message": "Blocked suspicious connection"
    }
  ]
}`;

export default function FileUpload() {
  const [isUploading, setIsUploading] = useState(false);
  const [showInstructions, setShowInstructions] = useState(false);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const uploadMutation = useMutation({
    mutationFn: async (file: File) => {
      const formData = new FormData();
      formData.append('file', file);
      
      // Raw on purpose: apiRequest JSON-stringifies its body, which would
      // destroy the multipart form. The tenant scope still has to travel, or a
      // superadmin uploading into the selected tenant lands the logs in their own.
      const response = await fetch('/api/files/upload', {
        method: 'POST',
        body: formData,
        credentials: 'include',
        headers: tenantHeaders(),
      });
      
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({ message: response.statusText }));
        throw new Error(errorData.message || 'Upload failed');
      }
      
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/files'] });
      queryClient.invalidateQueries({ queryKey: ['/api/metrics'] });
      toast({
        title: "Security logs uploaded successfully",
        description: "Analyzing for threats using AI threat detection models.",
      });
      setIsUploading(false);
    },
    onError: (error: any) => {
      toast({
        title: "Upload failed",
        description: error.message || "Failed to upload file. Please try again.",
        variant: "destructive",
      });
      setIsUploading(false);
    },
  });

  const onDrop = useCallback((acceptedFiles: File[]) => {
    const file = acceptedFiles[0];
    if (file) {
      setIsUploading(true);
      uploadMutation.mutate(file);
    }
  }, [uploadMutation]);

  const { getRootProps, getInputProps, isDragActive, fileRejections } = useDropzone({
    onDrop,
    accept: {
      'text/csv': ['.csv'],
      'text/plain': ['.txt'],
      'application/json': ['.json'],
    },
    maxFiles: 1,
    maxSize: 10 * 1024 * 1024, // 10MB
  });

  const downloadSampleCSV = () => {
    const blob = new Blob([SAMPLE_CSV], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sample_security_logs.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const downloadSampleJSON = () => {
    const blob = new Blob([SAMPLE_JSON], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sample_security_logs.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-3">
      <div
        {...getRootProps()}
        className={`border-2 border-dashed rounded-lg p-4 transition-colors cursor-pointer ${
          isDragActive
            ? 'border-primary bg-primary/5'
            : 'border-gray-300 dark:border-gray-600 hover:border-primary dark:hover:border-primary'
        } ${isUploading ? 'opacity-50 cursor-not-allowed' : ''}`}
      >
        <input {...getInputProps()} disabled={isUploading} data-testid="input-security-logs" aria-label="Upload security log files" />
        <div className="text-center">
          {isUploading ? (
            <div className="animate-spin mx-auto w-6 h-6 border-2 border-primary border-t-transparent rounded-full mb-2" />
          ) : (
            <Upload className="mx-auto w-6 h-6 text-gray-400 dark:text-gray-500 mb-2" />
          )}
          <p className="text-sm text-gray-600 dark:text-gray-300">
            {isUploading
              ? 'Uploading...'
              : isDragActive
              ? 'Drop security logs here'
              : 'Upload Security Logs'
            }
          </p>
          <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">CSV, JSON, or TXT files up to 10MB</p>
        </div>
      </div>
      
      {fileRejections.length > 0 && (
        <div className="text-xs text-red-600 dark:text-red-400 flex items-center gap-1">
          <AlertCircle className="w-3 h-3" />
          {fileRejections[0].errors[0].message}
        </div>
      )}

      <Collapsible open={showInstructions} onOpenChange={setShowInstructions}>
        <CollapsibleTrigger asChild>
          <Button variant="ghost" size="sm" className="w-full text-xs text-gray-500 hover:text-gray-700 dark:text-gray-300">
            <HelpCircle className="w-3 h-3 mr-1" />
            {showInstructions ? 'Hide' : 'Show'} file format instructions
            {showInstructions ? <ChevronUp className="w-3 h-3 ml-1" /> : <ChevronDown className="w-3 h-3 ml-1" />}
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent className="mt-2">
          <div className="bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 rounded-lg p-3 text-xs space-y-3">
            <div className="flex items-start gap-2">
              <Info className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 flex-shrink-0" />
              <div>
                <p className="font-medium text-blue-800 dark:text-blue-200 mb-1">Supported File Formats</p>
                <ul className="text-blue-700 dark:text-blue-300 space-y-1 list-disc list-inside">
                  <li><strong>CSV</strong> - Comma-separated values with headers</li>
                  <li><strong>JSON</strong> - Structured log data</li>
                  <li><strong>TXT</strong> - Plain text log files (one event per line)</li>
                </ul>
              </div>
            </div>
            
            <div className="border-t border-blue-200 dark:border-blue-700 pt-2">
              <p className="font-medium text-blue-800 dark:text-blue-200 mb-1">Recommended CSV Columns:</p>
              <div className="text-blue-700 dark:text-blue-300 space-y-0.5">
                <div><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">timestamp</code> - Event date/time (ISO 8601)</div>
                <div><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">source_ip</code> - Source IP address</div>
                <div><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">destination_ip</code> - Destination IP</div>
                <div><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">action</code> - ALLOWED, BLOCKED, etc.</div>
                <div><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">severity</code> - info, low, medium, high, critical</div>
                <div><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">message</code> - Event description</div>
              </div>
            </div>

            <div className="flex gap-2 pt-1">
              <Button variant="outline" size="sm" onClick={downloadSampleCSV} className="text-xs h-7">
                <Download className="w-3 h-3 mr-1" />
                Sample CSV
              </Button>
              <Button variant="outline" size="sm" onClick={downloadSampleJSON} className="text-xs h-7">
                <Download className="w-3 h-3 mr-1" />
                Sample JSON
              </Button>
            </div>
          </div>
        </CollapsibleContent>
      </Collapsible>
    </div>
  );
}
