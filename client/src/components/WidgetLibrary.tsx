import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { 
  BarChart3, 
  LineChart, 
  PieChart, 
  Activity, 
  Shield, 
  AlertTriangle,
  FileText,
  Target,
  TrendingUp,
  Users,
  Clock,
  Globe,
  Plus
} from "lucide-react";

export interface WidgetType {
  id: string;
  name: string;
  description: string;
  icon: React.ComponentType<any>;
  category: 'metrics' | 'charts' | 'tables' | 'visualizations';
  dataSource: string;
  defaultSize: { width: number; height: number };
  configurable: string[];
}

export const WIDGET_TYPES: WidgetType[] = [
  // ─── New enhanced widget types ─────────────────────────────────────────────
  {
    id: 'metric_card',
    name: 'Metric Card',
    description: 'Shows a single key metric number (e.g. Open Offenses, Critical Alerts, IOC Count)',
    icon: Activity,
    category: 'metrics',
    dataSource: 'system-metrics',
    defaultSize: { width: 3, height: 2 },
    configurable: ['title', 'metric', 'autoRefresh'],
  },
  {
    id: 'alert_trend_chart',
    name: 'Alert Trend Chart',
    description: 'Line chart of alerts over time, grouped by severity or category',
    icon: LineChart,
    category: 'charts',
    dataSource: 'ai-insights',
    defaultSize: { width: 6, height: 4 },
    configurable: ['title', 'days', 'groupBy'],
  },
  {
    id: 'top_sources_bar_chart',
    name: 'Top Sources Bar Chart',
    description: 'Horizontal bar chart showing top log sources by event count',
    icon: BarChart3,
    category: 'charts',
    dataSource: 'security-logs',
    defaultSize: { width: 5, height: 4 },
    configurable: ['title', 'limit'],
  },
  {
    id: 'category_donut_chart',
    name: 'Category Donut Chart',
    description: 'Donut chart showing offense/log categories breakdown',
    icon: PieChart,
    category: 'charts',
    dataSource: 'system-metrics',
    defaultSize: { width: 4, height: 4 },
    configurable: ['title'],
  },
  {
    id: 'recent_alerts_list',
    name: 'Recent Alerts List',
    description: 'Scrollable table of latest security alerts/offenses with severity filter',
    icon: AlertTriangle,
    category: 'tables',
    dataSource: 'ai-insights',
    defaultSize: { width: 6, height: 5 },
    configurable: ['title', 'limit', 'severity'],
  },
  {
    id: 'mitre_coverage_heatmap',
    name: 'MITRE Coverage Heatmap',
    description: 'Tactic × count heatmap showing MITRE ATT&CK tactic coverage',
    icon: Globe,
    category: 'visualizations',
    dataSource: 'ai-insights',
    defaultSize: { width: 6, height: 5 },
    configurable: ['title'],
  },

  // ─── Original widget types ─────────────────────────────────────────────────
  // Metrics Widgets
  {
    id: 'threat-score-metric',
    name: 'Threat Score',
    description: 'Display current threat level with AI-calculated score',
    icon: Shield,
    category: 'metrics',
    dataSource: 'ai-insights',
    defaultSize: { width: 3, height: 2 },
    configurable: ['title', 'threshold', 'colors', 'timeRange']
  },
  {
    id: 'critical-alerts-metric',
    name: 'Critical Alerts',
    description: 'Count of active critical security alerts',
    icon: AlertTriangle,
    category: 'metrics',
    dataSource: 'ai-insights',
    defaultSize: { width: 3, height: 2 },
    configurable: ['title', 'severity', 'timeRange']
  },
  {
    id: 'logs-processed-metric',
    name: 'Logs Processed',
    description: 'Total number of security logs processed',
    icon: FileText,
    category: 'metrics',
    dataSource: 'system-metrics',
    defaultSize: { width: 3, height: 2 },
    configurable: ['title', 'timeRange', 'format']
  },
  {
    id: 'active-sessions-metric',
    name: 'Active Sessions',
    description: 'Current number of active user sessions',
    icon: Users,
    category: 'metrics',
    dataSource: 'system-metrics',
    defaultSize: { width: 3, height: 2 },
    configurable: ['title', 'autoRefresh']
  },

  // Chart Widgets
  {
    id: 'threat-timeline-chart',
    name: 'Threat Timeline',
    description: 'Time series chart of detected threats over time',
    icon: LineChart,
    category: 'charts',
    dataSource: 'ai-insights',
    defaultSize: { width: 6, height: 4 },
    configurable: ['title', 'timeRange', 'groupBy', 'severity', 'chartType']
  },
  {
    id: 'threat-severity-chart',
    name: 'Threat Severity Distribution',
    description: 'Pie chart showing distribution of threats by severity',
    icon: PieChart,
    category: 'charts',
    dataSource: 'ai-insights',
    defaultSize: { width: 4, height: 4 },
    configurable: ['title', 'timeRange', 'colors']
  },
  {
    id: 'attack-vectors-chart',
    name: 'Attack Vectors',
    description: 'Bar chart of different attack types detected',
    icon: BarChart3,
    category: 'charts',
    dataSource: 'ai-insights',
    defaultSize: { width: 6, height: 4 },
    configurable: ['title', 'timeRange', 'limit', 'colors']
  },
  {
    id: 'network-activity-chart',
    name: 'Network Activity',
    description: 'Real-time network traffic and security events',
    icon: Activity,
    category: 'charts',
    dataSource: 'security-logs',
    defaultSize: { width: 8, height: 4 },
    configurable: ['title', 'timeRange', 'eventTypes', 'autoRefresh']
  },

  // Table Widgets
  {
    id: 'recent-threats-table',
    name: 'Recent Threats',
    description: 'Table of most recent threat detections with details',
    icon: Target,
    category: 'tables',
    dataSource: 'ai-insights',
    defaultSize: { width: 8, height: 6 },
    configurable: ['title', 'limit', 'columns', 'severity', 'timeRange']
  },
  {
    id: 'security-logs-table',
    name: 'Security Event Logs',
    description: 'Real-time feed of security events and activities',
    icon: FileText,
    category: 'tables',
    dataSource: 'security-logs',
    defaultSize: { width: 12, height: 6 },
    configurable: ['title', 'limit', 'columns', 'eventTypes', 'autoRefresh']
  },
  {
    id: 'top-ips-table',
    name: 'Top Source IPs',
    description: 'Most active IP addresses in security events',
    icon: Globe,
    category: 'tables',
    dataSource: 'security-logs',
    defaultSize: { width: 6, height: 5 },
    configurable: ['title', 'limit', 'timeRange', 'blockedOnly']
  },

  // Visualization Widgets
  {
    id: 'threat-map',
    name: 'Threat Map',
    description: 'Geographic visualization of threats and attacks',
    icon: Globe,
    category: 'visualizations',
    dataSource: 'ai-insights',
    defaultSize: { width: 8, height: 6 },
    configurable: ['title', 'timeRange', 'severity', 'showDetails']
  },
  {
    id: 'security-posture',
    name: 'Security Posture',
    description: 'Overall security health indicator with metrics',
    icon: Shield,
    category: 'visualizations',
    dataSource: 'system-metrics',
    defaultSize: { width: 6, height: 4 },
    configurable: ['title', 'metrics', 'thresholds']
  },
  {
    id: 'trend-indicator',
    name: 'Trend Indicator',
    description: 'Visual indicator of security trends and improvements',
    icon: TrendingUp,
    category: 'visualizations',
    dataSource: 'ai-insights',
    defaultSize: { width: 4, height: 3 },
    configurable: ['title', 'metric', 'timeRange', 'direction']
  }
];

interface WidgetLibraryProps {
  onWidgetSelect: (widgetType: WidgetType) => void;
  selectedCategory?: string;
}

export function WidgetLibrary({ onWidgetSelect, selectedCategory }: WidgetLibraryProps) {
  const categories = [
    { id: 'all', name: 'All Widgets', count: WIDGET_TYPES.length },
    { id: 'metrics', name: 'Metrics', count: WIDGET_TYPES.filter(w => w.category === 'metrics').length },
    { id: 'charts', name: 'Charts', count: WIDGET_TYPES.filter(w => w.category === 'charts').length },
    { id: 'tables', name: 'Tables', count: WIDGET_TYPES.filter(w => w.category === 'tables').length },
    { id: 'visualizations', name: 'Visualizations', count: WIDGET_TYPES.filter(w => w.category === 'visualizations').length },
  ];

  const filteredWidgets = selectedCategory && selectedCategory !== 'all' 
    ? WIDGET_TYPES.filter(widget => widget.category === selectedCategory)
    : WIDGET_TYPES;

  const getCategoryColor = (category: string) => {
    switch (category) {
      case 'metrics': return 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200';
      case 'charts': return 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200';
      case 'tables': return 'bg-purple-100 text-purple-800 dark:bg-purple-900 dark:text-purple-200';
      case 'visualizations': return 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200';
      default: return 'bg-gray-100 text-gray-800 dark:bg-gray-900 dark:text-gray-200';
    }
  };

  return (
    <div className="space-y-6" data-testid="container-widget-library">
      <div className="flex flex-wrap gap-2" data-testid="container-widget-categories">
        {categories.map((category) => (
          <Badge
            key={category.id}
            variant={selectedCategory === category.id ? "default" : "outline"}
            className="cursor-pointer"
            data-testid={`badge-category-${category.id}`}
          >
            {category.name} ({category.count})
          </Badge>
        ))}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4" data-testid="grid-widget-types">
        {filteredWidgets.map((widget) => {
          const IconComponent = widget.icon;
          
          return (
            <Card 
              key={widget.id} 
              className="hover:shadow-md transition-shadow cursor-pointer group"
              data-testid={`card-widget-${widget.id}`}
            >
              <CardHeader className="pb-3">
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-3">
                    <div className="p-2 rounded-lg bg-primary/10">
                      <IconComponent className="h-5 w-5 text-primary" />
                    </div>
                    <div>
                      <CardTitle className="text-base" data-testid={`text-widget-name-${widget.id}`}>
                        {widget.name}
                      </CardTitle>
                      <Badge 
                        className={`text-xs ${getCategoryColor(widget.category)}`}
                        data-testid={`badge-widget-category-${widget.id}`}
                      >
                        {widget.category}
                      </Badge>
                    </div>
                  </div>
                </div>
              </CardHeader>
              
              <CardContent className="space-y-4">
                <CardDescription data-testid={`text-widget-description-${widget.id}`}>
                  {widget.description}
                </CardDescription>
                
                <div className="space-y-2">
                  <div className="text-xs text-muted-foreground">
                    <span className="font-medium">Data Source:</span> {widget.dataSource.replace('_', ' ')}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    <span className="font-medium">Size:</span> {widget.defaultSize.width}×{widget.defaultSize.height} grid units
                  </div>
                  {widget.configurable.length > 0 && (
                    <div className="text-xs text-muted-foreground">
                      <span className="font-medium">Configurable:</span> {widget.configurable.slice(0, 3).join(', ')}
                      {widget.configurable.length > 3 && '...'}
                    </div>
                  )}
                </div>

                <Button
                  onClick={() => onWidgetSelect(widget)}
                  className="w-full"
                  size="sm"
                  data-testid={`button-add-widget-${widget.id}`}
                >
                  <Plus className="h-4 w-4 mr-2" />
                  Add Widget
                </Button>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {filteredWidgets.length === 0 && (
        <div className="text-center py-12" data-testid="text-no-widgets">
          <div className="text-muted-foreground">
            No widgets found in the selected category.
          </div>
        </div>
      )}
    </div>
  );
}