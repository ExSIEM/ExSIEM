import { useState, useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { 
  Edit3, 
  Trash2, 
  Move, 
  RefreshCw, 
  TrendingUp, 
  TrendingDown,
  AlertTriangle,
  Shield,
  Activity,
  BarChart3,
  LineChart,
  PieChart
} from "lucide-react";
import { LineChart as RechartsLineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { BarChart as RechartsBarChart, Bar } from 'recharts';
import { PieChart as RechartsPieChart, Cell, Pie } from 'recharts';

interface DashboardWidgetData {
  id: string;
  widgetType: string;
  title: string;
  dataSource: string;
  position: { x: number; y: number; width: number; height: number };
  configuration: any;
  filters?: any;
  refreshInterval: number;
  isVisible: boolean;
}

interface DashboardWidgetProps {
  widget: DashboardWidgetData;
  isEditing: boolean;
  onEdit: () => void;
  onDelete: () => void;
  onPositionChange: (newPosition: any) => void;
}

export function DashboardWidget({ 
  widget, 
  isEditing, 
  onEdit, 
  onDelete, 
  onPositionChange 
}: DashboardWidgetProps) {
  const [lastRefresh, setLastRefresh] = useState(new Date());
  const [refreshKey, setRefreshKey] = useState(0);

  // Fetch widget data based on data source
  const { data: widgetData, isLoading, error, refetch } = useQuery({
    queryKey: [`/api/dashboard-data/${widget.dataSource}`, widget.id, refreshKey],
    queryFn: () => {
      const params = new URLSearchParams();
      
      // Add configuration parameters
      if (widget.configuration.limit) {
        params.append('limit', widget.configuration.limit.toString());
      }
      if (widget.configuration.severity?.length > 0) {
        params.append('severity', widget.configuration.severity.join(','));
      }
      if (widget.configuration.timeRange) {
        params.append('timeRange', widget.configuration.timeRange);
      }
      
      const url = `/api/dashboard-data/${widget.dataSource}${params.toString() ? '?' + params.toString() : ''}`;
      return fetch(url, { credentials: 'include' }).then(res => {
        if (!res.ok) throw new Error(`API error ${res.status}`);
        return res.json();
      });
    },
    enabled: widget.isVisible,
    refetchInterval: widget.configuration.autoRefresh ? widget.refreshInterval * 1000 : false,
  });

  // Handle manual refresh
  const handleRefresh = () => {
    setRefreshKey(prev => prev + 1);
    setLastRefresh(new Date());
    refetch();
  };

  // Auto-refresh effect
  useEffect(() => {
    if (widget.configuration.autoRefresh) {
      const interval = setInterval(() => {
        setLastRefresh(new Date());
      }, widget.refreshInterval * 1000);
      
      return () => clearInterval(interval);
    }
  }, [widget.refreshInterval, widget.configuration.autoRefresh]);

  // Render widget content based on type
  const renderWidgetContent = () => {
    if (isLoading) {
      return (
        <div className="flex items-center justify-center h-full" data-testid="widget-loading">
          <div className="flex items-center gap-2 text-muted-foreground">
            <RefreshCw className="h-4 w-4 animate-spin" />
            Loading...
          </div>
        </div>
      );
    }

    if (error) {
      return (
        <div className="flex items-center justify-center h-full" data-testid="widget-error">
          <div className="text-center text-muted-foreground">
            <AlertTriangle className="h-8 w-8 mx-auto mb-2" />
            <div className="text-sm">Failed to load data</div>
            <Button 
              variant="outline" 
              size="sm" 
              onClick={handleRefresh} 
              className="mt-2"
              data-testid="button-retry-widget"
            >
              Retry
            </Button>
          </div>
        </div>
      );
    }

    switch (widget.widgetType) {
      case 'threat-score-metric':
        return renderThreatScoreMetric(widgetData);
      case 'critical-alerts-metric':
        return renderCriticalAlertsMetric(widgetData);
      case 'logs-processed-metric':
        return renderLogsProcessedMetric(widgetData);
      case 'threat-timeline-chart':
        return renderThreatTimelineChart(widgetData);
      case 'threat-severity-chart':
        return renderThreatSeverityChart(widgetData);
      case 'recent-threats-table':
        return renderRecentThreatsTable(widgetData);
      case 'security-logs-table':
        return renderSecurityLogsTable(widgetData);
      default:
        return renderDefaultWidget(widgetData);
    }
  };

  const renderThreatScoreMetric = (data: any) => {
    const items = Array.isArray(data) ? data : [];
    const averageScore = items.length > 0
      ? items.reduce((sum: number, item: any) => sum + parseFloat(item.threatScore || 0), 0) / items.length
      : 0;
    const scoreColor = averageScore > 7 ? 'text-red-600' : averageScore > 4 ? 'text-yellow-600' : 'text-green-600';
    
    return (
      <div className="flex flex-col items-center justify-center h-full" data-testid="threat-score-content">
        <div className={`text-4xl font-bold ${scoreColor}`}>
          {averageScore.toFixed(1)}
        </div>
        <div className="text-sm text-muted-foreground">Threat Score</div>
        <Badge variant={averageScore > 7 ? "destructive" : averageScore > 4 ? "secondary" : "default"}>
          {averageScore > 7 ? 'High Risk' : averageScore > 4 ? 'Medium Risk' : 'Low Risk'}
        </Badge>
      </div>
    );
  };

  const renderCriticalAlertsMetric = (data: any) => {
    const criticalCount = data?.filter((item: any) => item.severity === 'critical')?.length || 0;
    
    return (
      <div className="flex flex-col items-center justify-center h-full" data-testid="critical-alerts-content">
        <div className="text-4xl font-bold text-red-600">
          {criticalCount}
        </div>
        <div className="text-sm text-muted-foreground">Critical Alerts</div>
        {criticalCount > 0 && (
          <div className="flex items-center gap-1 text-red-600 text-xs">
            <TrendingUp className="h-3 w-3" />
            Active
          </div>
        )}
      </div>
    );
  };

  const renderLogsProcessedMetric = (data: any) => {
    const logCount = data?.logsProcessed || 0;
    
    return (
      <div className="flex flex-col items-center justify-center h-full" data-testid="logs-processed-content">
        <div className="text-4xl font-bold text-blue-600">
          {logCount.toLocaleString()}
        </div>
        <div className="text-sm text-muted-foreground">Logs Processed</div>
        <div className="text-xs text-muted-foreground">
          Last 24h
        </div>
      </div>
    );
  };

  const renderThreatTimelineChart = (data: any) => {
    if (!Array.isArray(data) || data.length === 0) {
      return <div className="flex items-center justify-center h-full text-muted-foreground">No data available</div>;
    }

    const chartData = data.map((item: any) => ({
      time: new Date(item.createdAt).toLocaleDateString(),
      threats: 1,
      score: parseFloat(item.threatScore || 0)
    }));

    return (
      <div className="h-full p-2" data-testid="threat-timeline-content">
        <ResponsiveContainer width="100%" height="100%">
          <RechartsLineChart data={chartData}>
            <CartesianGrid strokeDasharray="3 3" />
            <XAxis dataKey="time" />
            <YAxis />
            <Tooltip />
            <Line type="monotone" dataKey="threats" stroke="#8884d8" />
          </RechartsLineChart>
        </ResponsiveContainer>
      </div>
    );
  };

  const renderThreatSeverityChart = (data: any) => {
    if (!Array.isArray(data) || data.length === 0) {
      return <div className="flex items-center justify-center h-full text-muted-foreground">No data available</div>;
    }

    const severityCounts = data.reduce((acc: any, item: any) => {
      acc[item.severity] = (acc[item.severity] || 0) + 1;
      return acc;
    }, {});

    const chartData = Object.entries(severityCounts).map(([severity, count]) => ({
      name: severity,
      value: count,
      fill: severity === 'critical' ? '#ef4444' : severity === 'high' ? '#f97316' : severity === 'medium' ? '#eab308' : '#22c55e'
    }));

    return (
      <div className="h-full p-2" data-testid="threat-severity-content">
        <ResponsiveContainer width="100%" height="100%">
          <RechartsPieChart>
            <Pie
              data={chartData}
              cx="50%"
              cy="50%"
              labelLine={false}
              outerRadius={80}
              fill="#8884d8"
              dataKey="value"
              label={({ name, value }) => `${name}: ${value}`}
            >
              {chartData.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={entry.fill} />
              ))}
            </Pie>
            <Tooltip />
          </RechartsPieChart>
        </ResponsiveContainer>
      </div>
    );
  };

  const renderRecentThreatsTable = (data: any) => {
    if (!Array.isArray(data) || data.length === 0) {
      return <div className="flex items-center justify-center h-full text-muted-foreground">No threats detected</div>;
    }

    return (
      <div className="h-full overflow-auto" data-testid="recent-threats-content">
        <div className="space-y-2 p-2">
          {data.slice(0, widget.configuration.limit || 10).map((threat: any, index: number) => (
            <div key={threat.id || index} className="flex items-center justify-between p-2 border rounded">
              <div className="flex-1">
                <div className="font-medium text-sm">{threat.title}</div>
                <div className="text-xs text-muted-foreground">{threat.description}</div>
              </div>
              <div className="flex items-center gap-2">
                <Badge variant={threat.severity === 'critical' ? 'destructive' : 'secondary'}>
                  {threat.severity}
                </Badge>
                <div className="text-xs text-muted-foreground">
                  {threat.threatScore}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  };

  const renderSecurityLogsTable = (data: any) => {
    if (!Array.isArray(data) || data.length === 0) {
      return <div className="flex items-center justify-center h-full text-muted-foreground">No security logs</div>;
    }

    return (
      <div className="h-full overflow-auto" data-testid="security-logs-content">
        <div className="space-y-1 p-2">
          {data.slice(0, widget.configuration.limit || 20).map((log: any, index: number) => (
            <div key={log.id || index} className="flex items-center gap-2 p-1 text-xs border-b">
              <div className="text-muted-foreground">
                {new Date(log.timestamp || log.createdAt).toLocaleTimeString()}
              </div>
              <div className="flex-1">
                {log.event || log.title}
              </div>
              <Badge variant="outline" className="text-xs">
                {log.severity || 'info'}
              </Badge>
            </div>
          ))}
        </div>
      </div>
    );
  };

  const renderDefaultWidget = (data: any) => {
    return (
      <div className="flex flex-col items-center justify-center h-full text-muted-foreground" data-testid="default-widget-content">
        <Activity className="h-8 w-8 mb-2" />
        <div className="text-sm">Widget Type: {widget.widgetType}</div>
        <div className="text-xs">Data Source: {widget.dataSource}</div>
        {data && (
          <div className="text-xs mt-2">
            {Array.isArray(data) ? `${data.length} items` : 'Data loaded'}
          </div>
        )}
      </div>
    );
  };

  const getSeverityColor = (severity: string) => {
    switch (severity?.toLowerCase()) {
      case 'critical': return 'border-red-500 bg-red-50 dark:bg-red-900/20';
      case 'high': return 'border-orange-500 bg-orange-50 dark:bg-orange-900/20';
      case 'medium': return 'border-yellow-500 bg-yellow-50 dark:bg-yellow-900/20';
      case 'low': return 'border-green-500 bg-green-50 dark:bg-green-900/20';
      default: return '';
    }
  };

  return (
    <Card 
      className={`h-full flex flex-col ${isEditing ? 'ring-2 ring-blue-200' : ''}`}
      data-testid={`dashboard-widget-${widget.id}`}
    >
      <CardHeader className="pb-2 px-3 py-2">
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm font-medium" data-testid="widget-title">
            {widget.title}
          </CardTitle>
          
          <div className="flex items-center gap-1">
            {isEditing && (
              <>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={onEdit}
                  className="h-6 w-6 p-0"
                  data-testid="button-edit-widget"
                >
                  <Edit3 className="h-3 w-3" />
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={onDelete}
                  className="h-6 w-6 p-0 text-red-600"
                  data-testid="button-delete-widget"
                >
                  <Trash2 className="h-3 w-3" />
                </Button>
              </>
            )}
            
            <Button
              variant="ghost"
              size="sm"
              onClick={handleRefresh}
              className="h-6 w-6 p-0"
              data-testid="button-refresh-widget"
            >
              <RefreshCw className="h-3 w-3" />
            </Button>
          </div>
        </div>
        
        {widget.configuration.autoRefresh && (
          <div className="text-xs text-muted-foreground">
            Last updated: {lastRefresh.toLocaleTimeString()}
          </div>
        )}
      </CardHeader>
      
      <CardContent className="flex-1 p-3 pt-0">
        {renderWidgetContent()}
      </CardContent>
    </Card>
  );
}