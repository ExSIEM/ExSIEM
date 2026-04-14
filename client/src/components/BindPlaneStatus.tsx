import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Activity, Clock, CheckCircle, XCircle, AlertTriangle } from "lucide-react";
import type { Tenant, UploadedFile } from "@shared/schema";

interface BindPlaneStatusProps {
  tenant: Tenant;
}

export default function BindPlaneStatus({ tenant }: BindPlaneStatusProps) {
  const { data: files = [] } = useQuery<UploadedFile[]>({
    queryKey: ["/api/files", "tenant", tenant.id],
    refetchInterval: 30000, // Refresh every 30 seconds
  });

  // Filter files for this tenant's BindPlane agent
  const agentFiles = files.filter(file => 
    file.tenantId === tenant.id && file.bindplaneAgentId === tenant.bindplaneAgentId
  );

  // Calculate connection metrics
  const recentFiles = agentFiles.filter(file => {
    const fileDate = new Date(file.uploadedAt || Date.now());
    const fiveMinutesAgo = new Date(Date.now() - 5 * 60 * 1000);
    return fileDate > fiveMinutesAgo;
  });

  const lastUpload = agentFiles.length > 0 
    ? new Date(Math.max(...agentFiles.map(f => new Date(f.uploadedAt || Date.now()).getTime())))
    : null;

  const isOnline = recentFiles.length > 0;
  const connectionStatus = isOnline ? "online" : 
    (lastUpload && (Date.now() - lastUpload.getTime()) < 60 * 60 * 1000) ? "recent" : "offline";

  const getStatusColor = () => {
    switch (connectionStatus) {
      case "online": return "text-green-600";
      case "recent": return "text-yellow-600"; 
      case "offline": return "text-red-600";
      default: return "text-gray-600";
    }
  };

  const getStatusIcon = () => {
    switch (connectionStatus) {
      case "online": return <CheckCircle className="h-4 w-4 text-green-600" />;
      case "recent": return <AlertTriangle className="h-4 w-4 text-yellow-600" />;
      case "offline": return <XCircle className="h-4 w-4 text-red-600" />;
      default: return <Activity className="h-4 w-4 text-gray-600" />;
    }
  };

  const getStatusText = () => {
    switch (connectionStatus) {
      case "online": return "Online";
      case "recent": return "Recently Active";
      case "offline": return "Offline";
      default: return "Unknown";
    }
  };

  const formatLastSeen = () => {
    if (!lastUpload) return "Never";
    
    const now = Date.now();
    const diff = now - lastUpload.getTime();
    const minutes = Math.floor(diff / (1000 * 60));
    const hours = Math.floor(diff / (1000 * 60 * 60));
    const days = Math.floor(diff / (1000 * 60 * 60 * 24));

    if (minutes < 1) return "Just now";
    if (minutes < 60) return `${minutes}m ago`;
    if (hours < 24) return `${hours}h ago`;
    return `${days}d ago`;
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm font-medium">BindPlane Agent Status</CardTitle>
          <div className="flex items-center gap-2">
            {getStatusIcon()}
            <Badge variant={connectionStatus === "online" ? "default" : 
                          connectionStatus === "recent" ? "secondary" : "destructive"}>
              {getStatusText()}
            </Badge>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-2 gap-4 text-sm">
          <div>
            <p className="text-muted-foreground">Agent ID</p>
            <p className="font-mono text-xs">{tenant.bindplaneAgentId || "Not configured"}</p>
          </div>
          <div>
            <p className="text-muted-foreground">Last Upload</p>
            <p className="font-medium">{formatLastSeen()}</p>
          </div>
        </div>

        <div className="grid grid-cols-3 gap-4 pt-2 border-t">
          <div className="text-center">
            <div className="text-lg font-semibold">{agentFiles.length}</div>
            <div className="text-xs text-muted-foreground">Total Uploads</div>
          </div>
          <div className="text-center">
            <div className="text-lg font-semibold">{recentFiles.length}</div>
            <div className="text-xs text-muted-foreground">Last 5 min</div>
          </div>
          <div className="text-center">
            <div className="text-lg font-semibold">
              {agentFiles.filter(f => f.status === "completed").length}
            </div>
            <div className="text-xs text-muted-foreground">Processed</div>
          </div>
        </div>

        {agentFiles.length > 0 && (
          <div className="pt-2 border-t">
            <p className="text-xs text-muted-foreground mb-2">Recent Log Files</p>
            <div className="space-y-1 max-h-24 overflow-y-auto">
              {agentFiles.slice(0, 3).map((file) => (
                <div key={file.id} className="flex items-center justify-between text-xs">
                  <span className="truncate flex-1">{file.filename}</span>
                  <Badge variant="outline" className="ml-2 text-xs">
                    {file.status}
                  </Badge>
                </div>
              ))}
            </div>
          </div>
        )}

        {tenant.bindplaneAgentId && (
          <div className="pt-2 border-t">
            <p className="text-xs text-muted-foreground">BindPlane Endpoint URL</p>
            <code className="text-xs bg-muted p-2 rounded block mt-1">
              POST /api/bindplane/logs/{tenant.bindplaneAgentId}
            </code>
          </div>
        )}

        {tenant.fluentbitAgentId && (
          <div className="pt-2 border-t">
            <p className="text-xs text-muted-foreground">Fluent Bit Endpoint URL</p>
            <code className="text-xs bg-muted p-2 rounded block mt-1">
              POST /api/fluentbit/logs/{tenant.fluentbitAgentId}
            </code>
            <p className="text-xs text-muted-foreground mt-2">Fluent Bit HTTP Output Configuration:</p>
            <code className="text-xs bg-muted p-2 rounded block mt-1 whitespace-pre">
{`[OUTPUT]
    Name   http
    Match  *
    Host   your-exsiem-host.com
    Port   443
    URI    /api/fluentbit/logs/${tenant.fluentbitAgentId}
    Format json
    tls    on`}
            </code>
          </div>
        )}
      </CardContent>
    </Card>
  );
}