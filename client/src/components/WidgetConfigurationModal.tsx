import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from "@/components/ui/form";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import { Slider } from "@/components/ui/slider";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Settings, Palette, Filter, RefreshCw } from "lucide-react";
import type { WidgetType } from "./WidgetLibrary";

const widgetConfigSchema = z.object({
  title: z.string().min(1, "Title is required"),
  position: z.object({
    x: z.number().min(0),
    y: z.number().min(0),
    width: z.number().min(1).max(12),
    height: z.number().min(1).max(20),
  }),
  configuration: z.object({
    colors: z.string().default('default'),
    timeRange: z.string().default('24h'),
    limit: z.number().min(1).max(1000).default(10),
    autoRefresh: z.boolean().default(true),
    threshold: z.number().optional(),
    chartType: z.string().optional(),
    groupBy: z.string().optional(),
    severity: z.array(z.string()).default([]),
    eventTypes: z.array(z.string()).default([]),
    columns: z.array(z.string()).default([]),
    showDetails: z.boolean().default(true),
    metrics: z.array(z.string()).default([]),
    thresholds: z.object({
      warning: z.number().default(70),
      critical: z.number().default(90),
    }).default({ warning: 70, critical: 90 }),
    // New widget type fields
    metric: z.string().optional(),
    days: z.number().min(1).max(90).optional(),
  }),
  filters: z.object({
    severity: z.array(z.string()).default([]),
    category: z.array(z.string()).default([]),
    dateRange: z.object({
      start: z.string().optional(),
      end: z.string().optional(),
    }).optional(),
  }).prefault({}),
  refreshInterval: z.number().min(30).max(3600).default(300),
  isVisible: z.boolean().default(true),
});

type WidgetConfigForm = z.infer<typeof widgetConfigSchema>;

interface DashboardWidgetData {
  id?: string;
  widgetType: string;
  title: string;
  dataSource: string;
  position: { x: number; y: number; width: number; height: number };
  configuration: any;
  filters?: any;
  refreshInterval: number;
  isVisible: boolean;
}

interface WidgetConfigurationModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  widget: DashboardWidgetData;
  widgetType?: WidgetType;
  onSave: (widget: DashboardWidgetData) => void;
}

export function WidgetConfigurationModal({
  open,
  onOpenChange,
  widget,
  widgetType,
  onSave,
}: WidgetConfigurationModalProps) {
  const [activeTab, setActiveTab] = useState("general");

  const form = useForm<z.input<typeof widgetConfigSchema>, unknown, WidgetConfigForm>({
    resolver: zodResolver(widgetConfigSchema),
    defaultValues: {
      title: widget.title || widgetType?.name || '',
      position: widget.position || { x: 0, y: 0, width: 4, height: 3 },
      configuration: {
        colors: 'default',
        timeRange: '24h',
        limit: 10,
        autoRefresh: true,
        severity: [],
        eventTypes: [],
        columns: [],
        showDetails: true,
        metrics: [],
        thresholds: { warning: 70, critical: 90 },
        ...widget.configuration,
      },
      filters: widget.filters || {},
      refreshInterval: widget.refreshInterval || 300,
      isVisible: widget.isVisible !== false,
    },
  });

  const handleSubmit = (data: WidgetConfigForm) => {
    const updatedWidget: DashboardWidgetData = {
      ...widget,
      title: data.title,
      position: data.position,
      configuration: data.configuration,
      filters: data.filters,
      refreshInterval: data.refreshInterval,
      isVisible: data.isVisible,
    };
    
    onSave(updatedWidget);
  };

  const timeRangeOptions = [
    { value: '1h', label: 'Last Hour' },
    { value: '6h', label: 'Last 6 Hours' },
    { value: '24h', label: 'Last 24 Hours' },
    { value: '7d', label: 'Last Week' },
    { value: '30d', label: 'Last Month' },
    { value: 'custom', label: 'Custom Range' },
  ];

  const colorSchemeOptions = [
    { value: 'default', label: 'Default' },
    { value: 'blue', label: 'Blue' },
    { value: 'green', label: 'Green' },
    { value: 'red', label: 'Red' },
    { value: 'purple', label: 'Purple' },
    { value: 'orange', label: 'Orange' },
  ];

  const severityOptions = [
    { value: 'critical', label: 'Critical' },
    { value: 'high', label: 'High' },
    { value: 'medium', label: 'Medium' },
    { value: 'low', label: 'Low' },
  ];

  const chartTypeOptions = [
    { value: 'line', label: 'Line Chart' },
    { value: 'bar', label: 'Bar Chart' },
    { value: 'area', label: 'Area Chart' },
    { value: 'pie', label: 'Pie Chart' },
    { value: 'donut', label: 'Donut Chart' },
  ];

  const isConfigurable = (option: string) => {
    return widgetType?.configurable?.includes(option) || false;
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto" data-testid="dialog-widget-config">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2" data-testid="text-config-title">
            <Settings className="h-5 w-5" />
            Configure {widgetType?.name || 'Widget'}
          </DialogTitle>
          <DialogDescription data-testid="text-config-description">
            Customize the appearance, data source, and behavior of your widget.
          </DialogDescription>
        </DialogHeader>

        <Form {...form}>
          <form onSubmit={form.handleSubmit(handleSubmit)} className="space-y-6">
            <Tabs value={activeTab} onValueChange={setActiveTab}>
              <TabsList className="grid w-full grid-cols-4" data-testid="tabs-widget-config">
                <TabsTrigger value="general" data-testid="tab-general">General</TabsTrigger>
                <TabsTrigger value="appearance" data-testid="tab-appearance">Appearance</TabsTrigger>
                <TabsTrigger value="data" data-testid="tab-data">Data & Filters</TabsTrigger>
                <TabsTrigger value="advanced" data-testid="tab-advanced">Advanced</TabsTrigger>
              </TabsList>

              <TabsContent value="general" className="space-y-4">
                <Card>
                  <CardHeader>
                    <CardTitle className="text-lg">Basic Settings</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <FormField
                      control={form.control}
                      name="title"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Widget Title</FormLabel>
                          <FormControl>
                            <Input 
                              placeholder="Enter widget title..." 
                              {...field} 
                              data-testid="input-widget-title"
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <div className="grid grid-cols-2 gap-4">
                      <FormField
                        control={form.control}
                        name="position.width"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Width (Grid Units)</FormLabel>
                            <FormControl>
                              <NumberInput
                                min={1}
                                max={12}
                                name={field.name}
                                ref={field.ref}
                                onBlur={field.onBlur}
                                value={field.value}
                                onValueChange={field.onChange}
                                fallback={4}
                                data-testid="input-widget-width"
                              />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={form.control}
                        name="position.height"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Height (Grid Units)</FormLabel>
                            <FormControl>
                              <NumberInput
                                min={1}
                                max={20}
                                name={field.name}
                                ref={field.ref}
                                onBlur={field.onBlur}
                                value={field.value}
                                onValueChange={field.onChange}
                                fallback={3}
                                data-testid="input-widget-height"
                              />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <FormField
                      control={form.control}
                      name="isVisible"
                      render={({ field }) => (
                        <FormItem className="flex flex-row items-center justify-between rounded-lg border p-3">
                          <div className="space-y-0.5">
                            <FormLabel className="text-base">Visible</FormLabel>
                            <FormDescription>
                              Show this widget on the dashboard.
                            </FormDescription>
                          </div>
                          <FormControl>
                            <Switch
                              checked={field.value}
                              onCheckedChange={field.onChange}
                              data-testid="switch-widget-visible"
                            />
                          </FormControl>
                        </FormItem>
                      )}
                    />
                  </CardContent>
                </Card>
              </TabsContent>

              <TabsContent value="appearance" className="space-y-4">
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <Palette className="h-5 w-5" />
                      Visual Settings
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    {isConfigurable('colors') && (
                      <FormField
                        control={form.control}
                        name="configuration.colors"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Color Scheme</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value}>
                              <FormControl>
                                <SelectTrigger data-testid="select-color-scheme">
                                  <SelectValue placeholder="Select color scheme" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                {colorSchemeOptions.map((option) => (
                                  <SelectItem key={option.value} value={option.value}>
                                    {option.label}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}

                    {isConfigurable('chartType') && (
                      <FormField
                        control={form.control}
                        name="configuration.chartType"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Chart Type</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value}>
                              <FormControl>
                                <SelectTrigger data-testid="select-chart-type">
                                  <SelectValue placeholder="Select chart type" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                {chartTypeOptions.map((option) => (
                                  <SelectItem key={option.value} value={option.value}>
                                    {option.label}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}

                    {isConfigurable('threshold') && (
                      <FormField
                        control={form.control}
                        name="configuration.threshold"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Alert Threshold</FormLabel>
                            <FormControl>
                              <div className="space-y-2">
                                <Slider
                                  value={[field.value || 50]}
                                  onValueChange={(value) => field.onChange(value[0])}
                                  max={100}
                                  min={0}
                                  step={1}
                                  data-testid="slider-threshold"
                                />
                                <div className="text-sm text-muted-foreground">
                                  Current: {field.value || 50}%
                                </div>
                              </div>
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}
                  </CardContent>
                </Card>
              </TabsContent>

              <TabsContent value="data" className="space-y-4">
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <Filter className="h-5 w-5" />
                      Data Configuration
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    {isConfigurable('timeRange') && (
                      <FormField
                        control={form.control}
                        name="configuration.timeRange"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Time Range</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value}>
                              <FormControl>
                                <SelectTrigger data-testid="select-time-range">
                                  <SelectValue placeholder="Select time range" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                {timeRangeOptions.map((option) => (
                                  <SelectItem key={option.value} value={option.value}>
                                    {option.label}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}

                    {isConfigurable('limit') && (
                      <FormField
                        control={form.control}
                        name="configuration.limit"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Data Limit</FormLabel>
                            <FormControl>
                              <NumberInput
                                min={1}
                                max={1000}
                                name={field.name}
                                ref={field.ref}
                                onBlur={field.onBlur}
                                value={field.value}
                                onValueChange={field.onChange}
                                fallback={10}
                                data-testid="input-data-limit"
                              />
                            </FormControl>
                            <FormDescription>
                              Maximum number of items to display
                            </FormDescription>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}

                    {isConfigurable('severity') && (
                      <FormField
                        control={form.control}
                        name="configuration.severity"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Severity Filter</FormLabel>
                            <FormDescription>
                              Select severity levels to include
                            </FormDescription>
                            <div className="flex flex-wrap gap-2 mt-2">
                              {severityOptions.map((severity) => (
                                <Badge
                                  key={severity.value}
                                  variant={(field.value ?? []).includes(severity.value) ? "default" : "outline"}
                                  className="cursor-pointer"
                                  onClick={() => {
                                    const current = field.value || [];
                                    if (current.includes(severity.value)) {
                                      field.onChange(current.filter(s => s !== severity.value));
                                    } else {
                                      field.onChange([...current, severity.value]);
                                    }
                                  }}
                                  data-testid={`badge-severity-${severity.value}`}
                                >
                                  {severity.label}
                                </Badge>
                              ))}
                            </div>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}

                    {isConfigurable('metric') && (
                      <FormField
                        control={form.control}
                        name="configuration.metric"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Metric</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value || 'open_offenses'}>
                              <FormControl>
                                <SelectTrigger data-testid="select-metric">
                                  <SelectValue placeholder="Select metric to display" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                <SelectItem value="open_offenses">Open Offenses</SelectItem>
                                <SelectItem value="critical_alerts">Critical Alerts</SelectItem>
                                <SelectItem value="ioc_count">IOC Count</SelectItem>
                                <SelectItem value="total_logs_24h">Total Logs (24h)</SelectItem>
                                <SelectItem value="active_users">Active Users</SelectItem>
                                <SelectItem value="blocked_ips">Blocked IPs</SelectItem>
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}

                    {isConfigurable('days') && (
                      <FormField
                        control={form.control}
                        name="configuration.days"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Time Window (Days)</FormLabel>
                            <Select
                              onValueChange={(v) => field.onChange(parseInt(v))}
                              defaultValue={String(field.value || 7)}
                            >
                              <FormControl>
                                <SelectTrigger data-testid="select-days">
                                  <SelectValue placeholder="Select time window" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                <SelectItem value="7">Last 7 days</SelectItem>
                                <SelectItem value="14">Last 14 days</SelectItem>
                                <SelectItem value="30">Last 30 days</SelectItem>
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}

                    {isConfigurable('groupBy') && (
                      <FormField
                        control={form.control}
                        name="configuration.groupBy"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Group By</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value || 'severity'}>
                              <FormControl>
                                <SelectTrigger data-testid="select-group-by">
                                  <SelectValue placeholder="Select grouping" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                <SelectItem value="severity">Severity</SelectItem>
                                <SelectItem value="category">Category</SelectItem>
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}
                  </CardContent>
                </Card>
              </TabsContent>

              <TabsContent value="advanced" className="space-y-4">
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <RefreshCw className="h-5 w-5" />
                      Advanced Settings
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <FormField
                      control={form.control}
                      name="refreshInterval"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Refresh Interval (seconds)</FormLabel>
                          <FormControl>
                            <NumberInput
                              min={30}
                              max={3600}
                              name={field.name}
                              ref={field.ref}
                              onBlur={field.onBlur}
                              value={field.value}
                              onValueChange={field.onChange}
                              fallback={300}
                              data-testid="input-refresh-interval"
                            />
                          </FormControl>
                          <FormDescription>
                            How often the widget should refresh its data (30-3600 seconds)
                          </FormDescription>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    {isConfigurable('autoRefresh') && (
                      <FormField
                        control={form.control}
                        name="configuration.autoRefresh"
                        render={({ field }) => (
                          <FormItem className="flex flex-row items-center justify-between rounded-lg border p-3">
                            <div className="space-y-0.5">
                              <FormLabel className="text-base">Auto Refresh</FormLabel>
                              <FormDescription>
                                Automatically refresh widget data at the specified interval.
                              </FormDescription>
                            </div>
                            <FormControl>
                              <Switch
                                checked={field.value}
                                onCheckedChange={field.onChange}
                                data-testid="switch-auto-refresh"
                              />
                            </FormControl>
                          </FormItem>
                        )}
                      />
                    )}
                  </CardContent>
                </Card>
              </TabsContent>
            </Tabs>

            <div className="flex justify-end gap-3">
              <Button
                type="button"
                variant="outline"
                onClick={() => onOpenChange(false)}
                data-testid="button-cancel-config"
              >
                Cancel
              </Button>
              <Button type="submit" data-testid="button-save-config">
                Save Widget
              </Button>
            </div>
          </form>
        </Form>
      </DialogContent>
    </Dialog>
  );
}