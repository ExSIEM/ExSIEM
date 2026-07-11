import { useState, useEffect, useCallback } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { 
  Grid3X3, 
  Save, 
  Edit3, 
  Trash2, 
  Settings, 
  Plus,
  Eye,
  Layout,
  Move
} from "lucide-react";
import { WidgetLibrary, WIDGET_TYPES, type WidgetType } from "./WidgetLibrary";
import { WidgetConfigurationModal } from "./WidgetConfigurationModal";
import { DashboardWidget } from "./DashboardWidget";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";

interface GridPosition {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface DashboardWidgetData {
  id: string;
  widgetType: string;
  title: string;
  dataSource: string;
  position: GridPosition;
  configuration: any;
  filters?: any;
  refreshInterval: number;
  isVisible: boolean;
}

interface DashboardBuilderProps {
  dashboardId: string;
  isEditing: boolean;
  onSave?: () => void;
  onCancel?: () => void;
}

export function DashboardBuilder({ 
  dashboardId, 
  isEditing, 
  onSave, 
  onCancel 
}: DashboardBuilderProps) {
  const [widgets, setWidgets] = useState<DashboardWidgetData[]>([]);
  const [selectedWidget, setSelectedWidget] = useState<DashboardWidgetData | null>(null);
  const [showWidgetLibrary, setShowWidgetLibrary] = useState(false);
  const [showWidgetConfig, setShowWidgetConfig] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [dragWidget, setDragWidget] = useState<DashboardWidgetData | null>(null);
  const [previewMode, setPreviewMode] = useState(!isEditing);
  
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // Grid configuration
  const GRID_COLS = 12;
  const GRID_ROWS = 20;
  const CELL_SIZE = 80; // pixels

  // Fetch dashboard data
  const { data: dashboard } = useQuery<{ name: string; [key: string]: any }>({
    queryKey: ['/api/custom-dashboards', dashboardId],
    enabled: !!dashboardId,
  });

  // Fetch widgets
  const { data: widgetData, isLoading: widgetLoading } = useQuery<DashboardWidgetData[]>({
    queryKey: ['/api/custom-dashboards', dashboardId, 'widgets'],
    enabled: !!dashboardId,
  });

  // Update widgets when data changes
  useEffect(() => {
    if (widgetData) {
      setWidgets(widgetData);
    }
  }, [widgetData]);

  // Save widget mutation
  const saveWidget = useMutation({
    mutationFn: async (widget: Partial<DashboardWidgetData>) => {
      const url = widget.id 
        ? `/api/dashboard-widgets/${widget.id}`
        : `/api/custom-dashboards/${dashboardId}/widgets`;
      
      const response = await fetch(url, {
        method: widget.id ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(widget),
      });
      
      if (!response.ok) throw new Error('Failed to save widget');
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ 
        queryKey: ['/api/custom-dashboards', dashboardId, 'widgets'] 
      });
      toast({
        title: "Widget Saved",
        description: "Widget has been saved successfully.",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to save widget",
        variant: "destructive",
      });
    },
  });

  // Delete widget mutation
  const deleteWidget = useMutation({
    mutationFn: async (widgetId: string) => {
      const response = await fetch(`/api/dashboard-widgets/${widgetId}`, {
        method: 'DELETE',
        credentials: 'include',
      });
      if (!response.ok) throw new Error('Failed to delete widget');
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ 
        queryKey: ['/api/custom-dashboards', dashboardId, 'widgets'] 
      });
      toast({
        title: "Widget Deleted",
        description: "Widget has been removed from the dashboard.",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to delete widget",
        variant: "destructive",
      });
    },
  });

  // Find available position for new widget
  const findAvailablePosition = (width: number, height: number): GridPosition => {
    const occupied = new Set<string>();
    
    // Mark occupied cells
    widgets.forEach(widget => {
      for (let x = widget.position.x; x < widget.position.x + widget.position.width; x++) {
        for (let y = widget.position.y; y < widget.position.y + widget.position.height; y++) {
          occupied.add(`${x},${y}`);
        }
      }
    });

    // Find first available position
    for (let y = 0; y <= GRID_ROWS - height; y++) {
      for (let x = 0; x <= GRID_COLS - width; x++) {
        let canPlace = true;
        
        for (let dx = 0; dx < width && canPlace; dx++) {
          for (let dy = 0; dy < height && canPlace; dy++) {
            if (occupied.has(`${x + dx},${y + dy}`)) {
              canPlace = false;
            }
          }
        }
        
        if (canPlace) {
          return { x, y, width, height };
        }
      }
    }

    // If no space found, place at bottom
    return { x: 0, y: GRID_ROWS, width, height };
  };

  // Handle widget selection from library
  const handleWidgetSelect = (widgetType: WidgetType) => {
    const position = findAvailablePosition(
      widgetType.defaultSize.width, 
      widgetType.defaultSize.height
    );

    const newWidget: Partial<DashboardWidgetData> = {
      widgetType: widgetType.id,
      title: widgetType.name,
      dataSource: widgetType.dataSource,
      position,
      configuration: {
        colors: 'default',
        timeRange: '24h',
        limit: 10,
        autoRefresh: true
      },
      filters: {},
      refreshInterval: 300,
      isVisible: true,
    };

    setSelectedWidget(newWidget as DashboardWidgetData);
    setShowWidgetLibrary(false);
    setShowWidgetConfig(true);
  };

  // Handle widget configuration save
  const handleWidgetConfigSave = (widgetData: DashboardWidgetData) => {
    saveWidget.mutate(widgetData);
    setShowWidgetConfig(false);
    setSelectedWidget(null);
  };

  // Handle widget edit
  const handleWidgetEdit = (widget: DashboardWidgetData) => {
    setSelectedWidget(widget);
    setShowWidgetConfig(true);
  };

  // Handle widget delete
  const handleWidgetDelete = (widget: DashboardWidgetData) => {
    if (widget.id) {
      deleteWidget.mutate(widget.id);
    }
  };

  // Handle widget position update
  const updateWidgetPosition = (widgetId: string, newPosition: GridPosition) => {
    const widget = widgets.find(w => w.id === widgetId);
    if (widget && widget.id) {
      saveWidget.mutate({
        ...widget,
        position: newPosition
      });
    }
  };

  // Grid cell click handler for widget placement
  const handleCellClick = (x: number, y: number) => {
    if (!isEditing || !selectedWidget) return;
    
    const updatedWidget = {
      ...selectedWidget,
      position: { ...selectedWidget.position, x, y }
    };
    setSelectedWidget(updatedWidget);
  };

  const renderGrid = () => {
    const cells = [];
    
    for (let y = 0; y < GRID_ROWS; y++) {
      for (let x = 0; x < GRID_COLS; x++) {
        const isOccupied = widgets.some(widget => 
          x >= widget.position.x && x < widget.position.x + widget.position.width &&
          y >= widget.position.y && y < widget.position.y + widget.position.height
        );

        cells.push(
          <div
            key={`${x}-${y}`}
            className={`
              border border-gray-200 dark:border-gray-700 
              ${isOccupied ? 'bg-blue-50 dark:bg-blue-900/20' : 'bg-gray-50 dark:bg-gray-800/50'}
              ${isEditing ? 'cursor-pointer hover:bg-blue-100 dark:hover:bg-blue-800/30' : ''}
            `}
            style={{
              width: CELL_SIZE,
              height: CELL_SIZE,
            }}
            onClick={() => handleCellClick(x, y)}
            data-testid={`grid-cell-${x}-${y}`}
          />
        );
      }
    }

    return (
      <div 
        className="relative"
        style={{
          display: 'grid',
          gridTemplateColumns: `repeat(${GRID_COLS}, ${CELL_SIZE}px)`,
          gridTemplateRows: `repeat(${GRID_ROWS}, ${CELL_SIZE}px)`,
          gap: 1,
        }}
        data-testid="dashboard-grid"
      >
        {cells}
        
        {/* Render widgets on top of grid */}
        {widgets.map(widget => (
          <div
            key={widget.id}
            className="absolute"
            style={{
              left: widget.position.x * (CELL_SIZE + 1),
              top: widget.position.y * (CELL_SIZE + 1),
              width: widget.position.width * CELL_SIZE + (widget.position.width - 1),
              height: widget.position.height * CELL_SIZE + (widget.position.height - 1),
              zIndex: 10,
            }}
            data-testid={`widget-container-${widget.id}`}
          >
            <DashboardWidget
              widget={widget}
              isEditing={isEditing}
              onEdit={() => handleWidgetEdit(widget)}
              onDelete={() => handleWidgetDelete(widget)}
              onPositionChange={(newPosition) => updateWidgetPosition(widget.id, newPosition)}
            />
          </div>
        ))}
      </div>
    );
  };

  if (widgetLoading) {
    return (
      <div className="flex items-center justify-center p-8" data-testid="loading-dashboard">
        <div className="text-muted-foreground">Loading dashboard...</div>
      </div>
    );
  }

  return (
    <div className="space-y-6" data-testid="dashboard-builder">
      {/* Builder Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <h2 className="text-2xl font-bold" data-testid="text-dashboard-name">
            {dashboard?.name || 'Custom Dashboard'}
          </h2>
          <Badge variant={previewMode ? "default" : "secondary"} data-testid="badge-mode">
            {previewMode ? 'Preview' : 'Edit'} Mode
          </Badge>
        </div>

        <div className="flex items-center gap-2">
          {isEditing && (
            <>
              <Button
                onClick={() => setPreviewMode(!previewMode)}
                variant="outline"
                size="sm"
                data-testid="button-toggle-preview"
              >
                <Eye className="h-4 w-4 mr-2" />
                {previewMode ? 'Edit' : 'Preview'}
              </Button>
              
              <Button
                onClick={() => setShowWidgetLibrary(true)}
                variant="outline"
                size="sm"
                data-testid="button-add-widget"
              >
                <Plus className="h-4 w-4 mr-2" />
                Add Widget
              </Button>

              <Button
                onClick={onSave}
                size="sm"
                data-testid="button-save-dashboard"
              >
                <Save className="h-4 w-4 mr-2" />
                Save
              </Button>

              <Button
                onClick={onCancel}
                variant="outline"
                size="sm"
                data-testid="button-cancel-edit"
              >
                Cancel
              </Button>
            </>
          )}
        </div>
      </div>

      {/* Dashboard Grid */}
      <div className="border rounded-lg bg-white dark:bg-gray-900 p-4 overflow-auto">
        {renderGrid()}
      </div>

      {widgets.length === 0 && (
        <div className="text-center py-12 border border-dashed rounded-lg" data-testid="empty-dashboard">
          <Layout className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
          <h3 className="text-lg font-medium mb-2">No widgets added yet</h3>
          <p className="text-muted-foreground mb-4">
            Start building your dashboard by adding widgets from the library.
          </p>
          {isEditing && (
            <Button
              onClick={() => setShowWidgetLibrary(true)}
              data-testid="button-add-first-widget"
            >
              <Plus className="h-4 w-4 mr-2" />
              Add Your First Widget
            </Button>
          )}
        </div>
      )}

      {/* Widget Library Modal */}
      <Dialog open={showWidgetLibrary} onOpenChange={setShowWidgetLibrary}>
        <DialogContent className="max-w-6xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle data-testid="text-widget-library-title">Widget Library</DialogTitle>
          </DialogHeader>
          <WidgetLibrary onWidgetSelect={handleWidgetSelect} />
        </DialogContent>
      </Dialog>

      {/* Widget Configuration Modal */}
      {selectedWidget && (
        <WidgetConfigurationModal
          // Remount per widget so react-hook-form re-seeds its defaultValues — the
          // modal only unmounts on Save, so Edit A → Cancel → Edit B previously showed
          // A's values and saving B wrote A's fields onto B.
          key={selectedWidget.id ?? "new"}
          open={showWidgetConfig}
          onOpenChange={setShowWidgetConfig}
          widget={selectedWidget}
          widgetType={WIDGET_TYPES.find(t => t.id === selectedWidget.widgetType)}
          onSave={handleWidgetConfigSave as any}
        />
      )}
    </div>
  );
}