# ExSIEM Dashboard & Visualization APIs Guide

## Overview

ExSIEM provides comprehensive dashboard and visualization capabilities including custom dashboards, AI-generated dashboards, widgets, and data visualization APIs. This guide covers all dashboard management and visualization endpoints.

## Table of Contents

- [Custom Dashboard Management](#custom-dashboard-management)
- [Dashboard Widgets](#dashboard-widgets)
- [AI Dashboard Generation](#ai-dashboard-generation)
- [Data Source APIs](#data-source-apis)
- [Dashboard Sharing](#dashboard-sharing)
- [Visualization Components](#visualization-components)
- [Dashboard Templates](#dashboard-templates)
- [Implementation Examples](#implementation-examples)
- [Best Practices](#best-practices)

## Custom Dashboard Management

### Dashboard Data Model

```typescript
interface CustomDashboard {
  id: string;                    // Unique dashboard identifier
  name: string;                  // Dashboard name
  description?: string;          // Dashboard description
  layout: DashboardLayout;       // Grid layout configuration
  widgets: Widget[];             // Dashboard widgets
  isPublic: boolean;             // Public visibility
  tags: string[];                // Categorization tags
  theme: DashboardTheme;         // Visual theme
  refreshInterval: number;       // Auto-refresh interval (seconds)
  permissions: DashboardPermission[]; // Access permissions
  metadata: DashboardMetadata;   // Additional metadata
  createdBy: string;             // Creator user ID
  tenantId: string;              // Tenant isolation
  createdAt: Date;
  updatedAt: Date;
}

interface DashboardLayout {
  rows: number;                  // Grid rows
  columns: number;               // Grid columns
  gridSize: 'small' | 'medium' | 'large';
  responsive: boolean;           // Responsive layout
  margins: LayoutMargins;        // Grid margins
}

interface LayoutMargins {
  top: number;
  right: number;
  bottom: number;
  left: number;
}

type DashboardTheme = 'light' | 'dark' | 'cybersecurity' | 'minimal';

interface DashboardPermission {
  userId?: string;
  role?: string;
  permission: 'view' | 'edit' | 'admin';
}

interface DashboardMetadata {
  category: string;              // Dashboard category
  industry?: string;             // Industry specific
  useCase?: string;              // Use case description
  complexity: 'simple' | 'intermediate' | 'advanced';
  estimatedLoadTime: number;     // Performance metric
}
```

### Get All Dashboards

```http
GET /api/custom-dashboards
Authorization: Session
```

**Query Parameters:**
- `category`: Filter by category
- `isPublic`: Filter by visibility (true/false)
- `tags`: Filter by tags (comma-separated)
- `createdBy`: Filter by creator
- `limit`: Number of results (default: 50)
- `offset`: Pagination offset
- `sortBy`: Sort field (name, createdAt, updatedAt)
- `sortOrder`: Sort order (asc, desc)

**Response:**
```json
{
  "dashboards": [
    {
      "id": "dashboard-uuid-1",
      "name": "Security Operations Center",
      "description": "Main SOC monitoring dashboard with threat intelligence and system metrics",
      "layout": {
        "rows": 4,
        "columns": 6,
        "gridSize": "medium",
        "responsive": true
      },
      "widgets": [
        {
          "id": "widget-uuid-1",
          "type": "threat_trends",
          "title": "Threat Trends",
          "position": { "x": 0, "y": 0, "width": 3, "height": 2 }
        }
      ],
      "isPublic": false,
      "tags": ["soc", "security", "monitoring"],
      "theme": "cybersecurity",
      "refreshInterval": 30,
      "metadata": {
        "category": "security_operations",
        "useCase": "SOC monitoring and threat detection",
        "complexity": "advanced"
      },
      "createdBy": "admin-user-uuid",
      "createdAt": "2025-01-15T09:00:00Z"
    }
  ],
  "pagination": {
    "total": 25,
    "limit": 50,
    "offset": 0
  }
}
```

### Create Custom Dashboard

```http
POST /api/custom-dashboards
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "name": "Incident Response Dashboard",
  "description": "Comprehensive incident response monitoring and management",
  "layout": {
    "rows": 3,
    "columns": 4,
    "gridSize": "large",
    "responsive": true,
    "margins": {
      "top": 16,
      "right": 16,
      "bottom": 16,
      "left": 16
    }
  },
  "isPublic": true,
  "tags": ["incident-response", "security", "monitoring"],
  "theme": "cybersecurity",
  "refreshInterval": 60,
  "permissions": [
    {
      "role": "admin",
      "permission": "admin"
    },
    {
      "role": "analyst",
      "permission": "view"
    }
  ],
  "metadata": {
    "category": "incident_response",
    "useCase": "Real-time incident monitoring and response coordination",
    "complexity": "intermediate"
  }
}
```

**Response (201 Created):**
```json
{
  "id": "new-dashboard-uuid",
  "name": "Incident Response Dashboard",
  "description": "Comprehensive incident response monitoring and management",
  "layout": {
    "rows": 3,
    "columns": 4,
    "gridSize": "large",
    "responsive": true
  },
  "widgets": [],
  "isPublic": true,
  "theme": "cybersecurity",
  "refreshInterval": 60,
  "createdBy": "current-user-uuid",
  "createdAt": "2025-01-15T12:00:00Z"
}
```

### Update Dashboard

```http
PATCH /api/custom-dashboards/{dashboardId}
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "name": "Updated Dashboard Name",
  "description": "Updated description",
  "refreshInterval": 45,
  "tags": ["updated", "security", "monitoring"],
  "isPublic": false
}
```

### Delete Dashboard

```http
DELETE /api/custom-dashboards/{dashboardId}
Authorization: Session
```

**Response:** `204 No Content`

### Get Dashboard by ID

```http
GET /api/custom-dashboards/{dashboardId}
Authorization: Session
```

**Response:**
```json
{
  "id": "dashboard-uuid-1",
  "name": "Security Operations Center",
  "description": "Main SOC monitoring dashboard",
  "layout": {
    "rows": 4,
    "columns": 6,
    "gridSize": "medium",
    "responsive": true
  },
  "widgets": [
    {
      "id": "widget-uuid-1",
      "type": "threat_trends_chart",
      "title": "Threat Trends (7 days)",
      "dataSource": "ai_insights",
      "config": {
        "chartType": "line",
        "timeRange": "7d",
        "groupBy": "day",
        "metrics": ["threat_count", "severity_score"]
      },
      "position": {
        "x": 0,
        "y": 0,
        "width": 3,
        "height": 2
      }
    }
  ],
  "permissions": [
    {
      "role": "admin",
      "permission": "admin"
    }
  ],
  "performance": {
    "lastLoadTime": 1.23,
    "averageLoadTime": 1.45,
    "dataFreshness": "2025-01-15T11:58:00Z"
  }
}
```

## Dashboard Widgets

### Widget Data Model

```typescript
interface Widget {
  id: string;                    // Unique widget identifier
  type: WidgetType;              // Widget type
  title: string;                 // Widget title
  description?: string;          // Widget description
  dataSource: DataSource;        // Data source configuration
  config: WidgetConfig;          // Widget-specific configuration
  position: WidgetPosition;      // Grid position and size
  refreshInterval?: number;      // Widget-specific refresh interval
  filters: WidgetFilter[];       // Data filters
  styling: WidgetStyling;        // Visual styling
  interactivity: WidgetInteractivity; // Interactive features
  createdAt: Date;
  updatedAt: Date;
}

type WidgetType = 
  | 'chart' | 'metric_card' | 'table' | 'gauge' | 'heatmap' 
  | 'threat_map' | 'alert_list' | 'log_stream' | 'status_indicator'
  | 'progress_bar' | 'pie_chart' | 'bar_chart' | 'line_chart';

interface DataSource {
  type: 'api_endpoint' | 'sql_query' | 'static_data' | 'real_time_stream';
  endpoint?: string;             // API endpoint
  query?: string;                // SQL query
  parameters?: Record<string, any>; // Query parameters
  cacheTtl?: number;             // Cache TTL in seconds
}

interface WidgetPosition {
  x: number;                     // Grid X position
  y: number;                     // Grid Y position
  width: number;                 // Widget width (grid units)
  height: number;                // Widget height (grid units)
}

interface WidgetFilter {
  field: string;
  operator: 'equals' | 'contains' | 'greater_than' | 'less_than' | 'between';
  value: any;
  enabled: boolean;
}

interface WidgetStyling {
  backgroundColor?: string;
  borderColor?: string;
  textColor?: string;
  fontSize?: number;
  fontWeight?: 'normal' | 'bold';
  theme?: 'light' | 'dark' | 'custom';
}

interface WidgetInteractivity {
  clickable: boolean;
  drillDown?: DrillDownConfig;
  tooltip?: TooltipConfig;
  legend?: boolean;
}
```

### Add Widget to Dashboard

```http
POST /api/custom-dashboards/{dashboardId}/widgets
Authorization: Session
Content-Type: application/json
```

**Request Body (Chart Widget):**
```json
{
  "type": "line_chart",
  "title": "Threat Detection Trends",
  "description": "7-day trend of threat detections by severity",
  "dataSource": {
    "type": "api_endpoint",
    "endpoint": "/api/dashboard-data/threat-trends",
    "parameters": {
      "timeRange": "7d",
      "groupBy": "day"
    },
    "cacheTtl": 300
  },
  "config": {
    "chartType": "line",
    "xAxis": "date",
    "yAxis": "threat_count",
    "series": [
      {
        "name": "Critical",
        "field": "critical_threats",
        "color": "#dc2626"
      },
      {
        "name": "High",
        "field": "high_threats",
        "color": "#ea580c"
      },
      {
        "name": "Medium",
        "field": "medium_threats",
        "color": "#ca8a04"
      }
    ],
    "showLegend": true,
    "showGrid": true
  },
  "position": {
    "x": 0,
    "y": 0,
    "width": 4,
    "height": 3
  },
  "refreshInterval": 60,
  "styling": {
    "theme": "cybersecurity"
  },
  "interactivity": {
    "clickable": true,
    "tooltip": {
      "enabled": true,
      "showValues": true
    }
  }
}
```

**Request Body (Metric Card Widget):**
```json
{
  "type": "metric_card",
  "title": "Active Threats",
  "dataSource": {
    "type": "api_endpoint",
    "endpoint": "/api/dashboard-data/active-threats-count",
    "cacheTtl": 60
  },
  "config": {
    "metric": "active_threats",
    "format": "number",
    "prefix": "",
    "suffix": " threats",
    "trend": {
      "enabled": true,
      "field": "trend_percentage",
      "period": "24h"
    },
    "threshold": {
      "warning": 50,
      "critical": 100
    }
  },
  "position": {
    "x": 4,
    "y": 0,
    "width": 2,
    "height": 1
  },
  "styling": {
    "backgroundColor": "#1f2937",
    "textColor": "#ffffff",
    "fontSize": 24,
    "fontWeight": "bold"
  }
}
```

**Response (201 Created):**
```json
{
  "id": "new-widget-uuid",
  "type": "line_chart",
  "title": "Threat Detection Trends",
  "dataSource": {
    "type": "api_endpoint",
    "endpoint": "/api/dashboard-data/threat-trends"
  },
  "position": {
    "x": 0,
    "y": 0,
    "width": 4,
    "height": 3
  },
  "createdAt": "2025-01-15T12:00:00Z"
}
```

### Update Widget

```http
PUT /api/dashboard-widgets/{widgetId}
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "title": "Updated Widget Title",
  "config": {
    "chartType": "bar",
    "showLegend": false
  },
  "position": {
    "x": 2,
    "y": 1,
    "width": 3,
    "height": 2
  }
}
```

### Delete Widget

```http
DELETE /api/dashboard-widgets/{widgetId}
Authorization: Session
```

**Response:** `204 No Content`

## AI Dashboard Generation

### Generate Dashboard with AI

```http
POST /api/custom-dashboards/ai-generate
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "prompt": "Create a comprehensive security operations dashboard showing threat trends, top threats by severity, system performance metrics, and recent security alerts",
  "dashboardType": "security_operations",
  "complexity": "intermediate",
  "theme": "cybersecurity",
  "targetAudience": "soc_analysts",
  "dataTimeRange": "7d",
  "includeWidgets": [
    "threat_trends",
    "metric_cards",
    "alert_list",
    "performance_charts"
  ],
  "excludeWidgets": [
    "raw_logs",
    "complex_queries"
  ]
}
```

**Response:**
```json
{
  "generationId": "gen-uuid-123",
  "status": "completed",
  "dashboard": {
    "name": "AI-Generated Security Operations Dashboard",
    "description": "Comprehensive security monitoring dashboard with threat intelligence, system metrics, and alerting",
    "layout": {
      "rows": 4,
      "columns": 6,
      "gridSize": "medium",
      "responsive": true
    },
    "widgets": [
      {
        "type": "line_chart",
        "title": "Threat Detection Trends (7 days)",
        "dataSource": {
          "type": "api_endpoint",
          "endpoint": "/api/dashboard-data/threat-trends"
        },
        "position": { "x": 0, "y": 0, "width": 3, "height": 2 }
      },
      {
        "type": "metric_card",
        "title": "Critical Threats",
        "dataSource": {
          "type": "api_endpoint",
          "endpoint": "/api/dashboard-data/critical-threats-count"
        },
        "position": { "x": 3, "y": 0, "width": 1, "height": 1 }
      },
      {
        "type": "pie_chart",
        "title": "Threats by Category",
        "dataSource": {
          "type": "api_endpoint",
          "endpoint": "/api/dashboard-data/threats-by-category"
        },
        "position": { "x": 4, "y": 0, "width": 2, "height": 2 }
      }
    ],
    "theme": "cybersecurity",
    "refreshInterval": 30
  },
  "aiInsights": {
    "designReasoning": "Optimized layout for SOC analysts with critical metrics prominently displayed",
    "recommendedImprovements": [
      "Consider adding real-time log stream for immediate threat visibility",
      "Include geographic threat map for attack source visualization"
    ],
    "performanceOptimizations": [
      "Widgets configured with appropriate refresh intervals",
      "Data sources optimized for fast loading"
    ]
  },
  "estimatedPerformance": {
    "loadTime": "1.2s",
    "refreshTime": "0.8s",
    "dataVolume": "medium"
  }
}
```

### Preview AI Dashboard

```http
POST /api/custom-dashboards/ai-preview
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "prompt": "Create a simple dashboard for monitoring network security events",
  "complexity": "simple",
  "theme": "light"
}
```

**Response:**
```json
{
  "previewId": "preview-uuid-123",
  "mockup": {
    "layout": {
      "rows": 2,
      "columns": 4
    },
    "widgets": [
      {
        "type": "metric_card",
        "title": "Network Events",
        "position": { "x": 0, "y": 0, "width": 1, "height": 1 }
      },
      {
        "type": "bar_chart",
        "title": "Event Types",
        "position": { "x": 1, "y": 0, "width": 3, "height": 2 }
      }
    ]
  },
  "aiRecommendations": [
    "Simple layout ideal for quick network monitoring",
    "Consider adding time-based filtering for historical analysis"
  ]
}
```

## Data Source APIs

### Dashboard Data Endpoints

ExSIEM provides specialized data endpoints for dashboard widgets:

#### Threat Trends Data

```http
GET /api/dashboard-data/threat-trends
Authorization: Session
```

**Query Parameters:**
- `timeRange`: Time range (1h, 24h, 7d, 30d)
- `groupBy`: Grouping (hour, day, week)
- `severity`: Filter by severity levels

**Response:**
```json
{
  "data": [
    {
      "date": "2025-01-15",
      "critical_threats": 5,
      "high_threats": 12,
      "medium_threats": 23,
      "low_threats": 45,
      "total_threats": 85
    }
  ],
  "metadata": {
    "timeRange": "7d",
    "groupBy": "day",
    "totalRecords": 7,
    "lastUpdated": "2025-01-15T12:00:00Z"
  }
}
```

#### System Metrics Data

```http
GET /api/dashboard-data/system-metrics
Authorization: Session
```

**Response:**
```json
{
  "data": {
    "cpu_usage": 45.2,
    "memory_usage": 67.8,
    "disk_usage": 34.1,
    "network_io": {
      "ingress": 1024000,
      "egress": 768000
    },
    "ai_processing": {
      "queue_length": 12,
      "average_processing_time": 2.3,
      "success_rate": 0.95
    }
  },
  "timestamp": "2025-01-15T12:00:00Z"
}
```

#### Top Threats Data

```http
GET /api/dashboard-data/top-threats
Authorization: Session
```

**Query Parameters:**
- `limit`: Number of threats (default: 10)
- `timeRange`: Time range for analysis

**Response:**
```json
{
  "data": [
    {
      "threat_id": "threat-uuid-1",
      "name": "Emotet C2 Communication",
      "category": "malware",
      "severity": "critical",
      "count": 23,
      "first_seen": "2025-01-14T10:30:00Z",
      "last_seen": "2025-01-15T11:45:00Z",
      "affected_assets": ["web-server-01", "db-server-02"],
      "trend": "increasing"
    }
  ]
}
```

#### Alert Summary Data

```http
GET /api/dashboard-data/alert-summary
Authorization: Session
```

**Response:**
```json
{
  "data": {
    "total_alerts": 156,
    "open_alerts": 45,
    "critical_alerts": 8,
    "alerts_by_category": {
      "authentication": 23,
      "network": 67,
      "malware": 34,
      "data_exfiltration": 12,
      "privilege_escalation": 20
    },
    "recent_alerts": [
      {
        "id": "alert-uuid-1",
        "title": "Suspicious Login Activity",
        "severity": "high",
        "created_at": "2025-01-15T11:30:00Z"
      }
    ]
  }
}
```

## Dashboard Sharing

### Share Dashboard

```http
POST /api/custom-dashboards/{dashboardId}/share
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "shareType": "link",
  "permissions": "view",
  "expiresAt": "2025-02-15T00:00:00Z",
  "requiresAuthentication": true,
  "allowedUsers": ["user-uuid-1", "user-uuid-2"],
  "allowedRoles": ["analyst"],
  "shareSettings": {
    "allowExport": false,
    "allowModification": false,
    "watermark": true
  }
}
```

**Response:**
```json
{
  "shareId": "share-uuid-123",
  "shareUrl": "https://your-exsiem.com/shared/dashboard/share-uuid-123",
  "shareType": "link",
  "permissions": "view",
  "expiresAt": "2025-02-15T00:00:00Z",
  "createdAt": "2025-01-15T12:00:00Z"
}
```

### Get Dashboard Shares

```http
GET /api/custom-dashboards/{dashboardId}/shares
Authorization: Session
```

**Response:**
```json
[
  {
    "shareId": "share-uuid-123",
    "shareUrl": "https://your-exsiem.com/shared/dashboard/share-uuid-123",
    "shareType": "link",
    "permissions": "view",
    "expiresAt": "2025-02-15T00:00:00Z",
    "accessCount": 15,
    "lastAccessed": "2025-01-15T11:30:00Z",
    "createdAt": "2025-01-15T12:00:00Z"
  }
]
```

### Revoke Dashboard Share

```http
DELETE /api/custom-dashboards/shares/{shareId}
Authorization: Session
```

**Response:** `204 No Content`

## Visualization Components

### Chart Configuration Options

#### Line Chart Configuration
```typescript
interface LineChartConfig {
  chartType: 'line';
  xAxis: {
    field: string;
    type: 'datetime' | 'category' | 'numeric';
    label?: string;
    format?: string;
  };
  yAxis: {
    field: string;
    label?: string;
    format?: string;
    min?: number;
    max?: number;
  };
  series: ChartSeries[];
  showLegend: boolean;
  showGrid: boolean;
  smooth: boolean;
  fill: boolean;
}

interface ChartSeries {
  name: string;
  field: string;
  color: string;
  strokeWidth?: number;
  dashStyle?: 'solid' | 'dashed' | 'dotted';
}
```

#### Gauge Configuration
```typescript
interface GaugeConfig {
  min: number;
  max: number;
  value: string; // field name
  unit?: string;
  thresholds: GaugeThreshold[];
  showValue: boolean;
  showLabel: boolean;
}

interface GaugeThreshold {
  from: number;
  to: number;
  color: string;
  label?: string;
}
```

## Dashboard Templates

### Pre-built Dashboard Templates

ExSIEM provides several pre-built dashboard templates:

#### Security Operations Center Template
```json
{
  "templateId": "soc_template_v1",
  "name": "Security Operations Center",
  "description": "Comprehensive SOC monitoring dashboard",
  "category": "security_operations",
  "widgets": [
    {
      "type": "metric_card",
      "title": "Active Threats",
      "position": { "x": 0, "y": 0, "width": 1, "height": 1 }
    },
    {
      "type": "line_chart",
      "title": "Threat Trends",
      "position": { "x": 1, "y": 0, "width": 3, "height": 2 }
    },
    {
      "type": "alert_list",
      "title": "Recent Alerts",
      "position": { "x": 0, "y": 2, "width": 4, "height": 2 }
    }
  ]
}
```

### Apply Template

```http
POST /api/custom-dashboards/apply-template
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "templateId": "soc_template_v1",
  "name": "My SOC Dashboard",
  "customizations": {
    "theme": "dark",
    "refreshInterval": 30,
    "timeRange": "24h"
  }
}
```

## Implementation Examples

### Dashboard Builder Component

```typescript
import React, { useState } from 'react';
import { DragDropContext, Droppable, Draggable } from 'react-beautiful-dnd';

interface DashboardBuilderProps {
  dashboard: CustomDashboard;
  onUpdate: (dashboard: CustomDashboard) => void;
}

export const DashboardBuilder: React.FC<DashboardBuilderProps> = ({
  dashboard,
  onUpdate
}) => {
  const [selectedWidget, setSelectedWidget] = useState<Widget | null>(null);
  const [isAddingWidget, setIsAddingWidget] = useState(false);

  const addWidget = async (widgetConfig: Partial<Widget>) => {
    const response = await fetch(`/api/custom-dashboards/${dashboard.id}/widgets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify(widgetConfig)
    });

    if (response.ok) {
      const newWidget = await response.json();
      const updatedDashboard = {
        ...dashboard,
        widgets: [...dashboard.widgets, newWidget]
      };
      onUpdate(updatedDashboard);
    }
  };

  const updateWidget = async (widgetId: string, updates: Partial<Widget>) => {
    const response = await fetch(`/api/dashboard-widgets/${widgetId}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify(updates)
    });

    if (response.ok) {
      const updatedWidget = await response.json();
      const updatedDashboard = {
        ...dashboard,
        widgets: dashboard.widgets.map(w => 
          w.id === widgetId ? updatedWidget : w
        )
      };
      onUpdate(updatedDashboard);
    }
  };

  const deleteWidget = async (widgetId: string) => {
    const response = await fetch(`/api/dashboard-widgets/${widgetId}`, {
      method: 'DELETE',
      credentials: 'include'
    });

    if (response.ok) {
      const updatedDashboard = {
        ...dashboard,
        widgets: dashboard.widgets.filter(w => w.id !== widgetId)
      };
      onUpdate(updatedDashboard);
    }
  };

  return (
    <div className="dashboard-builder">
      <div className="builder-header flex justify-between items-center p-4 border-b">
        <h2 className="text-xl font-semibold">{dashboard.name}</h2>
        <div className="flex gap-2">
          <Button
            onClick={() => setIsAddingWidget(true)}
            data-testid="add-widget-button"
          >
            Add Widget
          </Button>
          <Button variant="outline">
            Preview
          </Button>
        </div>
      </div>

      <div className="builder-content flex">
        {/* Widget Palette */}
        <div className="widget-palette w-64 p-4 border-r">
          <h3 className="font-semibold mb-4">Available Widgets</h3>
          <div className="space-y-2">
            {[
              { type: 'metric_card', name: 'Metric Card', icon: '📊' },
              { type: 'line_chart', name: 'Line Chart', icon: '📈' },
              { type: 'bar_chart', name: 'Bar Chart', icon: '📊' },
              { type: 'pie_chart', name: 'Pie Chart', icon: '🥧' },
              { type: 'alert_list', name: 'Alert List', icon: '🚨' },
              { type: 'threat_map', name: 'Threat Map', icon: '🗺️' }
            ].map(widgetType => (
              <div
                key={widgetType.type}
                className="widget-type p-2 border rounded cursor-pointer hover:bg-gray-50"
                draggable
                data-testid={`widget-type-${widgetType.type}`}
              >
                <span className="mr-2">{widgetType.icon}</span>
                {widgetType.name}
              </div>
            ))}
          </div>
        </div>

        {/* Dashboard Grid */}
        <div className="dashboard-grid flex-1 p-4">
          <div 
            className="grid gap-4"
            style={{
              gridTemplateColumns: `repeat(${dashboard.layout.columns}, 1fr)`,
              gridTemplateRows: `repeat(${dashboard.layout.rows}, 200px)`
            }}
          >
            {dashboard.widgets.map(widget => (
              <div
                key={widget.id}
                className="widget-container border rounded p-4 relative"
                style={{
                  gridColumn: `${widget.position.x + 1} / span ${widget.position.width}`,
                  gridRow: `${widget.position.y + 1} / span ${widget.position.height}`
                }}
                onClick={() => setSelectedWidget(widget)}
                data-testid={`widget-${widget.id}`}
              >
                <div className="widget-header flex justify-between items-center mb-2">
                  <h4 className="font-medium">{widget.title}</h4>
                  <div className="widget-controls flex gap-1">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedWidget(widget);
                      }}
                    >
                      ⚙️
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={(e) => {
                        e.stopPropagation();
                        deleteWidget(widget.id);
                      }}
                    >
                      🗑️
                    </Button>
                  </div>
                </div>
                
                <div className="widget-preview">
                  <WidgetPreview widget={widget} />
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Widget Configuration Panel */}
        {selectedWidget && (
          <div className="widget-config w-80 p-4 border-l">
            <h3 className="font-semibold mb-4">Widget Configuration</h3>
            <WidgetConfigForm
              widget={selectedWidget}
              onUpdate={(updates) => updateWidget(selectedWidget.id, updates)}
              onClose={() => setSelectedWidget(null)}
            />
          </div>
        )}
      </div>
    </div>
  );
};
```

## Best Practices

### 1. Dashboard Design
- **Clear Hierarchy**: Organize information by importance and frequency of use
- **Consistent Layout**: Use consistent grid alignment and spacing
- **Color Coding**: Use colors meaningfully for status and severity indication
- **Performance**: Optimize data queries and refresh intervals

### 2. Widget Configuration
- **Appropriate Types**: Choose widget types that best represent your data
- **Data Freshness**: Set refresh intervals based on data update frequency
- **Interactive Elements**: Enable interactivity where it adds value
- **Responsive Design**: Ensure widgets work across different screen sizes

### 3. Data Management
- **Efficient Queries**: Optimize data source queries for performance
- **Caching Strategy**: Implement appropriate caching for frequently accessed data
- **Error Handling**: Handle data loading errors gracefully
- **Real-time Updates**: Use real-time data where immediate updates are critical

### 4. User Experience
- **Intuitive Navigation**: Make dashboards easy to navigate and understand
- **Customization**: Allow users to customize views and preferences
- **Export Capabilities**: Provide data export functionality where needed
- **Mobile Compatibility**: Ensure dashboards work on mobile devices

### 5. Security and Access
- **Role-Based Access**: Implement appropriate access controls
- **Data Sensitivity**: Be mindful of sensitive data in shared dashboards
- **Audit Logging**: Log dashboard access and modifications
- **Secure Sharing**: Use secure sharing mechanisms with appropriate expiration

---

This dashboard and visualization guide provides comprehensive coverage of ExSIEM's dashboard capabilities, enabling organizations to create effective security monitoring and analytics dashboards for their operations.