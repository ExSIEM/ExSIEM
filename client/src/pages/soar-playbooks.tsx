import { Link as RouterLink } from "wouter";
import { useState, useCallback, useEffect, useMemo, useRef } from "react";
import { useQuery, useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { PlaybookStepBasics } from "@/components/PlaybookStepBasics";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuSeparator, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { useRole } from "@/hooks/useRole";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { InheritedBadge, OptOutButton, PropagatedBadge, PropagationSwitches, usePropagationScope } from "@/components/tenants/PropagationControls";
import { relativeTime } from "@/lib/relativeTime";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { RoleGuard } from "@/components/RoleGuard";
import { AiPlaybookGenerateDialog, type AiDraft } from "@/components/AiPlaybookGenerateDialog";
import {
  ReactFlow,
  Node,
  Edge,
  Background,
  Controls,
  useNodesState,
  useEdgesState,
  MarkerType,
  Handle,
  Position,
  NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  MoreHorizontal,
  Rows3,
  AlignJustify,
  TrendingUp,
  CircleSlash,
  Zap,
  Plus,
  Play,
  Settings,
  Clock,
  CheckCircle,
  XCircle,
  AlertTriangle,
  Loader2,
  Trash2,
  Edit,
  Copy,
  History,
  Shield,
  Network,
  Mail,
  Bell,
  Code,
  GitBranch,
  List,
  LayoutDashboard,
  Save,
  X,
  TestTube,
  Search,
  Sparkles,
  Upload,
  ThumbsUp,
  ThumbsDown,
} from "lucide-react";
import { formatDateTime } from "@/lib/clock";
import { PlaybookScheduleEditor, browserTimeZone } from "@/components/PlaybookScheduleEditor";
import { describeSchedule, triggerProblem, withSchedule, DEFAULT_SCHEDULE, specToCron } from "@shared/playbookSchedule";

// ─── Interfaces ───────────────────────────────────────────────────────────────

interface Playbook {
  id: string;
  name: string;
  description: string;
  category: string;
  triggerType: string;
  triggerConditions: unknown;
  isEnabled: boolean;
  isTemplate: boolean;
  priority: number;
  estimatedDuration: number;
  requiresApproval: boolean;
  approvalTimeoutMinutes: number;
  tags: string[];
  icon?: string | null;
  executionCount: number;
  successCount: number;
  failureCount: number;
  lastExecutedAt: string;
  createdAt: string;
  // Policy propagation (tenant hierarchy, phase 2b): an own playbook can be
  // fired by the tenants below and run THERE with their connectors; an
  // inherited one arrives read-only, marked with the owner's NAME.
  appliesToChildren?: boolean;
  childMayDisable?: boolean;
  inherited?: boolean;
  inheritedFrom?: string | null;
  readOnly?: boolean;
  optedOut?: boolean;
  inheritedBy?: number;
  optOutCount?: number;
}

/** SQL-counted, estate-wide playbook totals from GET /api/soar/playbooks/stats. */
interface PlaybookStats {
  total: number;
  enabled: number;
  disabled: number;
  templates: number;
  neverRun: number;
  totalExecutions: number;
  totalSuccesses: number;
  totalFailures: number;
  successRate: number;
  /** Every category in the estate, for the filter — not just those on the loaded page. */
  categories?: string[];
  /** The hierarchy's share: enabled playbooks inherited from above, and own ones applied to child tenants. */
  inherited?: number;
  propagated?: number;
}

interface PlaybookStep {
  id: string;
  stepOrder: number;
  name: string;
  description: string;
  actionType: string;
  actionConfig: Record<string, unknown>;
  onSuccess: string;
  onFailure: string;
  timeoutSeconds: number;
  position?: { x: number; y: number };
}

interface Execution {
  id: string;
  playbookId: string;
  triggerSource: string;
  status: string;
  startedAt: string;
  completedAt: string;
  duration: number;
  stepsCompleted: number;
  totalSteps: number;
  stepsFailed: number;
  errorMessage: string;
  /** From the server, so a run names its playbook whatever the page has loaded. */
  playbookName?: string | null;
}

// ─── Static data ──────────────────────────────────────────────────────────────

/** Playbooks tab page size. */
const PLAYBOOK_PAGE = 50;

const actionTypes = [
  { value: "block_ip", label: "Block IP Address", icon: Shield },
  { value: "isolate_host", label: "Isolate Host", icon: Network },
  { value: "kill_process", label: "Kill Process (host agent)", icon: CircleSlash },
  { value: "agent_query", label: "Ask the Host (agent live query)", icon: Search },
  { value: "send_notification", label: "Send Notification", icon: Mail },
  { value: "create_ticket", label: "Create Ticket", icon: Bell },
  { value: "run_script", label: "Run Script", icon: Code },
  { value: "api_call", label: "API Call", icon: GitBranch },
  { value: "query_logs", label: "Query Logs", icon: History },
  { value: "enrichment", label: "Enrichment Lookup", icon: Settings },
  { value: "wait", label: "Wait/Delay", icon: Clock },
  { value: "condition", label: "Conditional Branch", icon: GitBranch },
  { value: "ai_triage", label: "AI Triage (verdict to branch on)", icon: Sparkles },
  { value: "ai_investigate", label: "AI Investigate (report)", icon: Sparkles },
  { value: "ai_agent", label: "AI Agent (autonomous, with limits)", icon: Sparkles },
];

/** What Add Step creates until the author picks: a step that changes nothing. */
const NEW_STEP_ACTION = "query_logs";

const playbookCategories = [
  { value: "incident_response", label: "Incident Response" },
  { value: "threat_containment", label: "Threat Containment" },
  { value: "investigation", label: "Investigation" },
  { value: "remediation", label: "Remediation" },
  { value: "notification", label: "Notification" },
];

const triggerTypes = [
  { value: "manual", label: "Manual Trigger" },
  { value: "alert_based", label: "Alert-Based" },
  { value: "offense_based", label: "Offense-Based" },
  { value: "scheduled", label: "Scheduled" },
  { value: "threshold", label: "Threshold-Based" },
];

/**
 * The lists above are the choices offered when AUTHORING a playbook, but the
 * shipped pack uses ~25 categories (access_management, ransomware_response,
 * ot_security, …). Looking a value up in the authoring list and rendering
 * `?.label` gave an empty badge for every one of them, so most playbooks
 * displayed a blank pill. Fall back to humanising the stored value.
 */
const humanizeEnum = (value: string) =>
  (value || "")
    .split("_")
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");

const categoryLabel = (value: string) =>
  playbookCategories.find((c) => c.value === value)?.label ?? humanizeEnum(value);

const triggerLabel = (value: string) =>
  triggerTypes.find((t) => t.value === value)?.label ?? humanizeEnum(value);

/** A playbook's schedule as the form holds it; a new one starts at 08:00 daily in the browser's zone. */
const scheduleOf = (conditions: unknown) => {
  const c = conditions && typeof conditions === "object" && !Array.isArray(conditions) ? (conditions as Record<string, unknown>) : {};
  return typeof c.schedule === "string" && c.schedule.trim()
    ? { schedule: c.schedule, timezone: typeof c.timezone === "string" && c.timezone ? c.timezone : "UTC" }
    : { schedule: specToCron(DEFAULT_SCHEDULE), timezone: browserTimeZone() };
};
/** What a form sends: the schedule joins the trigger conditions only for a scheduled playbook. */
const withTrigger = <T extends { triggerType: string; triggerConditions?: unknown; schedule: { schedule: string; timezone: string } }>(form: T) => {
  const { schedule, ...rest } = form;
  return form.triggerType === "scheduled"
    ? { ...rest, triggerConditions: withSchedule(form.triggerConditions, schedule.schedule, schedule.timezone) }
    : rest;
};

/** Category badge palette. Every tone carries a dark-mode variant. */
const CATEGORY_TONE_CLASS: Record<string, string> = {
  red: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300",
  orange: "bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-300",
  amber: "bg-amber-100 text-amber-800 dark:bg-amber-900/30 dark:text-amber-300",
  green: "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300",
  blue: "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300",
  cyan: "bg-cyan-100 text-cyan-800 dark:bg-cyan-900/30 dark:text-cyan-300",
  violet: "bg-violet-100 text-violet-800 dark:bg-violet-900/30 dark:text-violet-300",
  purple: "bg-purple-100 text-purple-800 dark:bg-purple-900/30 dark:text-purple-300",
  slate: "bg-slate-100 text-slate-700 dark:bg-muted dark:text-foreground/80",
};

/** Groups the shipped pack's ~25 categories into response families. */
const CATEGORY_TONE: Record<string, string> = {
  incident_response: "red",
  ransomware_response: "red",
  endpoint_response: "red",
  availability_threat: "red",
  threat_containment: "orange",
  insider_threat: "orange",
  identity_threat: "orange",
  supply_chain: "orange",
  vulnerability_management: "amber",
  vulnerability_response: "amber",
  resource_abuse: "amber",
  remediation: "green",
  identity_response: "green",
  access_management: "green",
  investigation: "blue",
  network_investigation: "blue",
  threat_hunting: "blue",
  threat_intelligence: "cyan",
  web_security: "cyan",
  cloud_security: "cyan",
  ot_security: "violet",
  phishing_response: "violet",
  notification: "purple",
  reporting: "purple",
  compliance: "slate",
  compliance_response: "slate",
};

// ─── Visual Builder Node Data Types ──────────────────────────────────────────

interface TriggerNodeData {
  label: string;
  triggerType: string;
  onDelete?: (id: string) => void;
  [key: string]: unknown;
}

interface ActionNodeData {
  label: string;
  actionType: string;
  stepOrder: number;
  onDelete?: (id: string) => void;
  [key: string]: unknown;
}

interface ConditionNodeData {
  label: string;
  field: string;
  operator: string;
  value: string;
  onDelete?: (id: string) => void;
  [key: string]: unknown;
}

interface EndNodeData {
  label: string;
  onDelete?: (id: string) => void;
  [key: string]: unknown;
}

// ─── Custom Node Components ───────────────────────────────────────────────────

function TriggerNode({ data, id }: NodeProps) {
  const d = data as TriggerNodeData;
  return (
    <div className="relative group px-4 py-3 rounded-lg border-2 border-green-500 bg-green-950/80 shadow-lg shadow-green-900/40 min-w-[160px]">
      <Handle type="source" position={Position.Bottom} className="!bg-green-400 !w-3 !h-3" />
      {d.onDelete && (
        <button
          aria-label={`Delete trigger node ${id}`}
          onClick={() => d.onDelete!(id)}
          className="absolute -top-2 -right-2 bg-sidebar border border-sidebar-border rounded-full w-5 h-5 flex items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity hover:bg-red-800 hover:border-red-600 z-10"
        >
          <X className="h-3 w-3 text-sidebar-foreground" />
        </button>
      )}
      <div className="flex items-center gap-2">
        <div className="p-1 rounded bg-green-800 flex-shrink-0">
          <Zap className="h-4 w-4 text-green-300" />
        </div>
        <div>
          <p className="text-xs font-bold text-green-200 uppercase tracking-wide">Trigger</p>
          <p className="text-xs text-green-400">{d.triggerType || d.label}</p>
        </div>
      </div>
    </div>
  );
}

function ActionNode({ data, id }: NodeProps) {
  const d = data as ActionNodeData;
  const actionDef = actionTypes.find((a) => a.value === d.actionType);
  const Icon = actionDef?.icon ?? Settings;
  return (
    <div className="relative group px-4 py-3 rounded-lg border-2 border-blue-500 bg-blue-950/80 shadow-lg shadow-blue-900/40 min-w-[170px]">
      <Handle type="target" position={Position.Top} className="!bg-blue-400 !w-3 !h-3" />
      <Handle type="source" position={Position.Bottom} className="!bg-blue-400 !w-3 !h-3" />
      {d.onDelete && (
        <button
          aria-label={`Delete action node ${id}`}
          onClick={() => d.onDelete!(id)}
          className="absolute -top-2 -right-2 bg-sidebar border border-sidebar-border rounded-full w-5 h-5 flex items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity hover:bg-red-800 hover:border-red-600 z-10"
        >
          <X className="h-3 w-3 text-sidebar-foreground" />
        </button>
      )}
      <div className="flex items-center gap-2">
        <div className="p-1 rounded bg-blue-800 flex-shrink-0">
          <Icon className="h-4 w-4 text-blue-300" />
        </div>
        <div>
          <p className="text-xs font-bold text-blue-200">Step {d.stepOrder}</p>
          <p className="text-xs text-blue-400 max-w-[120px] truncate">{d.label}</p>
          <p className="text-xs text-blue-500 max-w-[120px] truncate">{actionDef?.label ?? d.actionType}</p>
        </div>
      </div>
    </div>
  );
}

function ConditionNode({ data, id }: NodeProps) {
  const d = data as ConditionNodeData;
  return (
    <div className="relative group">
      {/* Diamond shape via transform */}
      <div
        className="relative px-4 py-3 border-2 border-yellow-500 bg-yellow-950/80 shadow-lg shadow-yellow-900/40 min-w-[160px]"
        style={{ clipPath: "polygon(50% 0%, 100% 50%, 50% 100%, 0% 50%)", minHeight: "80px" }}
      >
        <Handle type="target" position={Position.Top} className="!bg-yellow-400 !w-3 !h-3" />
        <Handle type="source" position={Position.Bottom} className="!bg-yellow-400 !w-3 !h-3" />
        <div className="flex items-center justify-center h-full">
          <div className="text-center">
            <p className="text-xs font-bold text-yellow-200">Condition</p>
            <p className="text-xs text-yellow-400 max-w-[110px] truncate">{d.label}</p>
          </div>
        </div>
      </div>
      {d.onDelete && (
        <button
          aria-label={`Delete condition node ${id}`}
          onClick={() => d.onDelete!(id)}
          className="absolute -top-2 -right-2 bg-sidebar border border-sidebar-border rounded-full w-5 h-5 flex items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity hover:bg-red-800 hover:border-red-600 z-10"
        >
          <X className="h-3 w-3 text-sidebar-foreground" />
        </button>
      )}
    </div>
  );
}

function EndNode({ data, id }: NodeProps) {
  const d = data as EndNodeData;
  return (
    <div className="relative group px-4 py-3 rounded-lg border-2 border-red-500 bg-red-950/80 shadow-lg shadow-red-900/40 min-w-[140px]">
      <Handle type="target" position={Position.Top} className="!bg-red-400 !w-3 !h-3" />
      {d.onDelete && (
        <button
          aria-label={`Delete end node ${id}`}
          onClick={() => d.onDelete!(id)}
          className="absolute -top-2 -right-2 bg-sidebar border border-sidebar-border rounded-full w-5 h-5 flex items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity hover:bg-red-800 hover:border-red-600 z-10"
        >
          <X className="h-3 w-3 text-sidebar-foreground" />
        </button>
      )}
      <div className="flex items-center gap-2 justify-center">
        <div className="p-1 rounded bg-red-800 flex-shrink-0">
          <XCircle className="h-4 w-4 text-red-300" />
        </div>
        <div>
          <p className="text-xs font-bold text-red-200 uppercase tracking-wide">End</p>
          <p className="text-xs text-red-400">{d.label}</p>
        </div>
      </div>
    </div>
  );
}

const playbookNodeTypes = {
  trigger: TriggerNode,
  action: ActionNode,
  condition: ConditionNode,
  end: EndNode,
};

// ─── Build flow graph from steps ─────────────────────────────────────────────

function buildPlaybookGraph(
  steps: PlaybookStep[],
  triggerType: string,
  onDelete: (id: string) => void,
): { nodes: Node[]; edges: Edge[] } {
  const CENTER_X = 300;
  const Y_STEP = 130;

  const nodes: Node[] = [];
  const edges: Edge[] = [];

  // Trigger node
  nodes.push({
    id: "trigger",
    type: "trigger",
    position: { x: CENTER_X, y: 40 },
    data: { label: triggerType, triggerType, onDelete },
  });

  steps.forEach((step, idx) => {
    const yPos = step.position?.y ?? (Y_STEP * (idx + 1) + 40);
    const xPos = step.position?.x ?? CENTER_X;
    const nodeId = `step-${step.id}`;

    const isCondition = step.actionType === "condition";
    nodes.push({
      id: nodeId,
      type: isCondition ? "condition" : "action",
      position: { x: xPos, y: yPos },
      data: {
        label: step.name,
        actionType: step.actionType,
        stepOrder: step.stepOrder,
        field: (step.actionConfig?.field as string) ?? "",
        operator: (step.actionConfig?.operator as string) ?? "",
        value: (step.actionConfig?.value as string) ?? "",
        onDelete,
      },
    });

    // Edge from previous node
    const sourceId = idx === 0 ? "trigger" : `step-${steps[idx - 1].id}`;
    edges.push({
      id: `e-${sourceId}-${nodeId}`,
      source: sourceId,
      target: nodeId,
      type: "smoothstep",
      animated: false,
      style: { stroke: "#3b82f6", strokeWidth: 2 },
      markerEnd: { type: MarkerType.ArrowClosed, color: "#3b82f6" },
    });
  });

  // End node
  const endY = Y_STEP * (steps.length + 1) + 40;
  const lastNodeId = steps.length > 0 ? `step-${steps[steps.length - 1].id}` : "trigger";
  nodes.push({
    id: "end",
    type: "end",
    position: { x: CENTER_X, y: endY },
    data: { label: "Playbook Complete", onDelete },
  });
  edges.push({
    id: `e-${lastNodeId}-end`,
    source: lastNodeId,
    target: "end",
    type: "smoothstep",
    animated: false,
    style: { stroke: "#ef4444", strokeWidth: 2 },
    markerEnd: { type: MarkerType.ArrowClosed, color: "#ef4444" },
  });

  return { nodes, edges };
}

// ─── Visual Builder Component ─────────────────────────────────────────────────

interface VisualBuilderProps {
  playbook: Playbook;
  steps: PlaybookStep[];
  onStepsChange: (steps: PlaybookStep[]) => void;
  onSave: () => void;
  isSaving: boolean;
}

function VisualBuilder({ playbook, steps, onStepsChange, onSave, isSaving }: VisualBuilderProps) {
  const [selectedStepId, setSelectedStepId] = useState<string | null>(null);
  // Server gates run_script step creation to admin/superadmin (PR #52).
  // Disable that option in the dropdown when the user can't actually save
  // it, with a tooltip explaining why — otherwise content devs configure
  // the step and get a confusing 403 when they hit Save.
  const { isAdmin } = useRole();

  const handleDeleteNode = useCallback(
    (nodeId: string) => {
      if (nodeId === "trigger" || nodeId === "end") return;
      const stepId = nodeId.replace("step-", "");
      onStepsChange(steps.filter((s) => s.id !== stepId));
      if (selectedStepId === stepId) setSelectedStepId(null);
    },
    [steps, onStepsChange, selectedStepId],
  );

  // Seed the graph once (lazy init — building it in the render body redid the
  // work every render just to be discarded); the effect below keeps it in sync.
  const [initialGraph] = useState(() =>
    buildPlaybookGraph(steps, playbook.triggerType, handleDeleteNode),
  );

  const [nodes, setNodes, onNodesChange] = useNodesState(initialGraph.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialGraph.edges);

  // Sync graph when steps change. A full rebuild replaces every node, so each
  // keystroke in the properties panel forced ReactFlow to re-measure the whole
  // graph. Edges here are derived purely from step order, so when the ordered id
  // list is unchanged (a pure edit) patch only node `data` in place; rebuild only
  // on add/remove/reorder. onDelete closes over `steps`, so patches must refresh
  // it too or deletes act on a stale array.
  const graphStructureRef = useRef(steps.map((s) => s.id).join("|"));
  useEffect(() => {
    const structure = steps.map((s) => s.id).join("|");
    if (structure === graphStructureRef.current) {
      const stepById = new Map(steps.map((s) => [s.id, s]));
      setNodes((nds) =>
        nds.map((node) => {
          if (node.id === "trigger") {
            return { ...node, data: { label: playbook.triggerType, triggerType: playbook.triggerType, onDelete: handleDeleteNode } };
          }
          if (node.id === "end") {
            return { ...node, data: { ...node.data, onDelete: handleDeleteNode } };
          }
          const step = stepById.get(node.id.replace("step-", ""));
          if (!step) return node;
          return {
            ...node,
            type: step.actionType === "condition" ? "condition" : "action",
            data: {
              label: step.name,
              actionType: step.actionType,
              stepOrder: step.stepOrder,
              field: (step.actionConfig?.field as string) ?? "",
              operator: (step.actionConfig?.operator as string) ?? "",
              value: (step.actionConfig?.value as string) ?? "",
              onDelete: handleDeleteNode,
            },
          };
        }),
      );
      return;
    }
    graphStructureRef.current = structure;
    const { nodes: freshNodes, edges: freshEdges } = buildPlaybookGraph(
      steps,
      playbook.triggerType,
      handleDeleteNode,
    );
    setNodes(freshNodes);
    setEdges(freshEdges);
  }, [steps, playbook.triggerType, handleDeleteNode, setNodes, setEdges]);

  // Sync node position changes back to steps — ONLY on a settled (drag-end) move.
  // ReactFlow fires `dimensions` changes right after every setNodes (node
  // measurement). The previous code wrote steps back on EVERY change, producing a
  // brand-new steps array each time; that changed the `steps` prop identity, which
  // re-ran the rebuild effect above, which called setNodes with fresh un-measured
  // nodes, which triggered another `dimensions` change — an infinite render loop
  // that pegged a CPU core and froze the Visual Builder the moment it opened (even
  // with zero steps, since the trigger/end nodes always measure). Ignore
  // dimensions/select and mid-drag updates; persist once when the drag settles, and
  // only if a position actually changed (no-op writes would re-arm the loop).
  const handleNodesChange = useCallback(
    (changes: Parameters<typeof onNodesChange>[0]) => {
      onNodesChange(changes);
      const settled = changes.filter(
        (c): c is Extract<typeof c, { type: "position" }> =>
          c.type === "position" && c.dragging === false && !!c.position,
      );
      if (settled.length === 0) return;
      const posById = new Map(settled.map((c) => [c.id, c.position!]));
      let changed = false;
      const updatedSteps = steps.map((step) => {
        const p = posById.get(`step-${step.id}`);
        if (p && (p.x !== step.position?.x || p.y !== step.position?.y)) {
          changed = true;
          return { ...step, position: { x: p.x, y: p.y } };
        }
        return step;
      });
      if (changed) onStepsChange(updatedSteps);
    },
    [onNodesChange, steps, onStepsChange],
  );

  const handleNodeClick = useCallback(
    (_: React.MouseEvent, node: Node) => {
      if (node.id === "trigger" || node.id === "end") {
        setSelectedStepId(null);
        return;
      }
      const stepId = node.id.replace("step-", "");
      setSelectedStepId(stepId);
    },
    [],
  );

  const addStep = useCallback(() => {
    const newStep: PlaybookStep = {
      id: `new-${Date.now()}`,
      stepOrder: steps.length + 1,
      name: `Step ${steps.length + 1}`,
      description: "",
      // A new step starts as one that only READS. It used to start as "Block IP
      // Address" — the first entry in the list — so Add Step, Save, Run was a
      // containment action nobody had chosen.
      actionType: NEW_STEP_ACTION,
      actionConfig: {},
      onSuccess: "continue",
      onFailure: "stop",
      timeoutSeconds: 60,
    };
    onStepsChange([...steps, newStep]);
    // Open it: the properties panel is where the step becomes something.
    setSelectedStepId(newStep.id);
  }, [steps, onStepsChange]);

  const selectedStep = steps.find((s) => s.id === selectedStepId) ?? null;

  const updateStep = useCallback(
    (updated: PlaybookStep) => {
      onStepsChange(steps.map((s) => (s.id === updated.id ? updated : s)));
    },
    [steps, onStepsChange],
  );

  return (
    <div className="flex gap-4">
      {/* Canvas */}
      <div className="flex-1">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2">
            <Badge variant="outline" className="text-xs border-border text-muted-foreground">
              {steps.length} step{steps.length !== 1 ? "s" : ""}
            </Badge>
            <span className="text-xs text-muted-foreground">Drag nodes to rearrange • Click to inspect</span>
          </div>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" onClick={addStep}>
              <Plus className="h-4 w-4 mr-1" />
              Add Step
            </Button>
            <Button size="sm" onClick={onSave} disabled={isSaving}>
              {isSaving ? <Loader2 className="h-4 w-4 mr-1 animate-spin" /> : <Save className="h-4 w-4 mr-1" />}
              Save
            </Button>
          </div>
        </div>

        <div style={{ height: 500 }} className="rounded-lg border border-sidebar-border bg-sidebar overflow-hidden">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={handleNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={handleNodeClick}
            nodeTypes={playbookNodeTypes}
            fitView
            fitViewOptions={{ padding: 0.25 }}
            nodesDraggable
            attributionPosition="bottom-left"
            className="bg-sidebar"
          >
            <Background color="hsl(var(--sidebar-border))" gap={20} size={1} />
            <Controls className="!bg-sidebar !border-sidebar-border [&_button]:!bg-sidebar [&_button]:!border-sidebar-border [&_button]:!text-foreground [&_button_svg]:!fill-current" />
          </ReactFlow>
        </div>
      </div>

      {/* Properties panel */}
      {selectedStep ? (
        <div className="w-72 flex-shrink-0">
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm font-semibold text-foreground">Step Properties</CardTitle>
                <button
                  onClick={() => setSelectedStepId(null)}
                  className="text-muted-foreground hover:text-foreground"
                  aria-label="Close step properties"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label className="text-xs text-muted-foreground">Step Name</Label>
                <Input
                  value={selectedStep.name}
                  onChange={(e) => updateStep({ ...selectedStep, name: e.target.value })}
                  className="text-sm"
                />
              </div>

              <div className="space-y-2">
                <Label className="text-xs text-muted-foreground">Action Type</Label>
                <Select
                  value={selectedStep.actionType}
                  onValueChange={(v) => updateStep({ ...selectedStep, actionType: v })}
                >
                  <SelectTrigger className="text-sm">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {actionTypes.map((a) => {
                      const adminOnly = a.value === "run_script";
                      const blocked = adminOnly && !isAdmin;
                      return (
                        <SelectItem
                          key={a.value}
                          value={a.value}
                          disabled={blocked}
                          title={blocked ? "Run Script steps execute shell commands on the host; only admins can save them." : undefined}
                        >
                          {a.label}{blocked ? " (admin only)" : ""}
                        </SelectItem>
                      );
                    })}
                  </SelectContent>
                </Select>
              </div>

              {/* Config fields per action type */}
              {selectedStep.actionType === "block_ip" && (
                <div className="space-y-2">
                  <Label className="text-xs text-muted-foreground">Target IP / CIDR</Label>
                  <Input
                    placeholder="e.g. 10.0.0.1 or {{triggerData.sourceIp}}"
                    value={(selectedStep.actionConfig?.target as string) ?? ""}
                    onChange={(e) =>
                      updateStep({
                        ...selectedStep,
                        actionConfig: { ...selectedStep.actionConfig, target: e.target.value },
                      })
                    }
                    className="text-sm"
                  />
                </div>
              )}

              {selectedStep.actionType === "isolate_host" && (
                <div className="space-y-2">
                  <Label className="text-xs text-muted-foreground">Hostname / IP</Label>
                  <Input
                    placeholder="e.g. {{triggerData.hostname}}"
                    value={(selectedStep.actionConfig?.hostname as string) ?? ""}
                    onChange={(e) =>
                      updateStep({
                        ...selectedStep,
                        actionConfig: { ...selectedStep.actionConfig, hostname: e.target.value },
                      })
                    }
                    className="text-sm"
                  />
                </div>
              )}

              {selectedStep.actionType === "kill_process" && (
                <>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Hostname / IP (blank = the trigger's host)</Label>
                    <Input placeholder="e.g. {{triggerData.hostname}}" value={(selectedStep.actionConfig?.hostname as string) ?? ""}
                      onChange={(e) => updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, hostname: e.target.value } })} className="text-sm" />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="space-y-2">
                      <Label className="text-xs text-muted-foreground">Process name</Label>
                      <Input placeholder="e.g. ncat or {{triggerData.processName}}" value={(selectedStep.actionConfig?.processName as string) ?? ""}
                        onChange={(e) => updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, processName: e.target.value } })} className="text-sm" />
                    </div>
                    <div className="space-y-2">
                      <Label className="text-xs text-muted-foreground">PID (wins over the name)</Label>
                      <Input placeholder="e.g. {{triggerData.pid}}" value={(selectedStep.actionConfig?.pid as string) ?? ""}
                        onChange={(e) => updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, pid: e.target.value } })} className="text-sm" />
                    </div>
                  </div>
                  <p className="text-[11px] text-muted-foreground">Queued for the host's live agent as a signed, time-limited action with this run as the audit reason. Protected targets are refused; without a covering agent the step fails unless allowManualFallback is set.</p>
                </>
              )}

              {selectedStep.actionType === "agent_query" && (
                <>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Hostname / IP (blank = the trigger's host)</Label>
                    <Input placeholder="e.g. {{triggerData.hostname}}" value={(selectedStep.actionConfig?.hostname as string) ?? ""}
                      onChange={(e) => updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, hostname: e.target.value } })} className="text-sm" />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="space-y-2">
                      <Label className="text-xs text-muted-foreground">Question</Label>
                      <Select value={(selectedStep.actionConfig?.queryType as string) ?? "processes"}
                        onValueChange={(v) => updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, queryType: v } })}>
                        <SelectTrigger className="text-sm"><SelectValue /></SelectTrigger>
                        <SelectContent>
                          {[["processes", "Running processes"], ["connections", "Network connections"], ["listening_ports", "Listening ports"], ["users", "Local users"], ["kernel_modules", "Kernel modules"], ["installed_package", "Installed package {name}"], ["service_status", "Service status {name}"], ["file", "File {path}"], ["find_file", "Find files {dir, namePattern}"]].map(([v, l]) => (
                            <SelectItem key={v} value={v}>{l}</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-2">
                      <Label className="text-xs text-muted-foreground">Wait for the answer (seconds, 0 = don't)</Label>
                      <Input type="number" min={0} max={300} value={(selectedStep.actionConfig?.waitSecs as number | string) ?? 30}
                        onChange={(e) => updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, waitSecs: e.target.value === "" ? undefined : Number(e.target.value) } })} className="text-sm" />
                    </div>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Parameters (JSON, for the questions that take one)</Label>
                    <Input placeholder={'e.g. {"path": "/etc/passwd"}'} value={typeof selectedStep.actionConfig?.params === "string" ? selectedStep.actionConfig.params : selectedStep.actionConfig?.params ? JSON.stringify(selectedStep.actionConfig.params) : ""}
                      onChange={(e) => { let v: unknown = e.target.value; try { v = e.target.value ? JSON.parse(e.target.value) : undefined; } catch { /* keep the text until it parses */ } updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, params: v } }); }} className="text-sm" />
                  </div>
                  <p className="text-[11px] text-muted-foreground">The answer is in this step's output ({"{{step_N_output.rows}}"}) for a condition, an AI triage or a case note; without waiting it lands on the Fleet Query page.</p>
                </>
              )}

              {selectedStep.actionType === "ai_triage" && (
                <>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Confidence threshold (0.5 to 1)</Label>
                    <Input
                      type="number"
                      step="0.05"
                      min={0.5}
                      max={1}
                      value={(selectedStep.actionConfig?.confidenceThreshold as number | string) ?? 0.85}
                      onChange={(e) =>
                        updateStep({
                          ...selectedStep,
                          actionConfig: { ...selectedStep.actionConfig, confidenceThreshold: e.target.value === "" ? undefined : Number(e.target.value) },
                        })
                      }
                      className="text-sm"
                    />
                    <p className="text-[11px] text-muted-foreground">
                      Below this the decision is <code>human_review</code>. Later steps branch on{" "}
                      <code>triage.decision</code> (auto_true_positive, auto_false_positive, human_review) and may use{" "}
                      <code>{"{{triage.summary}}"}</code>, <code>{"{{triage.confidence}}"}</code>, <code>{"{{triage.severity}}"}</code>.
                    </p>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">When the AI is not confident</Label>
                    <Select
                      value={(selectedStep.actionConfig?.onLowConfidence as string) ?? "continue"}
                      onValueChange={(v) =>
                        updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, onLowConfidence: v } })
                      }
                    >
                      <SelectTrigger className="text-sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="continue">Continue and let a condition branch on the decision</SelectItem>
                        <SelectItem value="end">End the playbook here</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Guidance for the model (optional)</Label>
                    <Textarea
                      placeholder="e.g. Vulnerability scans from 10.9.0.0/16 run nightly and are expected."
                      value={(selectedStep.actionConfig?.instructions as string) ?? ""}
                      onChange={(e) =>
                        updateStep({
                          ...selectedStep,
                          actionConfig: { ...selectedStep.actionConfig, instructions: e.target.value },
                        })
                      }
                      className="text-sm resize-none"
                      rows={3}
                    />
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    Reads only: the trigger, the last 24 hours of logs around its entities, local threat intel, BLADE anomalies and
                    MITRE matches. The verdict changes nothing by itself; block, isolate and disable steps you add after a condition
                    keep their approval gate. Routed by the <strong>triage</strong> task on AI Task Assignments.
                  </p>
                </>
              )}

              {selectedStep.actionType === "ai_investigate" && (
                <div className="space-y-2">
                  <Label className="text-xs text-muted-foreground">Question (optional)</Label>
                  <Textarea
                    placeholder="Defaults to: what happened, is it a true positive, what is the blast radius, what response is recommended?"
                    value={(selectedStep.actionConfig?.question as string) ?? ""}
                    onChange={(e) =>
                      updateStep({
                        ...selectedStep,
                        actionConfig: { ...selectedStep.actionConfig, question: e.target.value },
                      })
                    }
                    className="text-sm resize-none"
                    rows={3}
                  />
                  <p className="text-[11px] text-muted-foreground">
                    Runs the AI investigator with read-only actions and attaches its report as{" "}
                    <code>investigation.summary</code> and <code>investigation.report</code>. A response action it proposes is
                    recorded under <code>investigation.proposedActions</code>, never executed from here.
                  </p>
                </div>
              )}

              {selectedStep.actionType === "ai_agent" && (
                <>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Goal</Label>
                    <Textarea
                      placeholder="e.g. Establish whether {{triggerData.title}} is a real intrusion, what else the source touched, and what to do about it."
                      value={(selectedStep.actionConfig?.goal as string) ?? ""}
                      onChange={(e) =>
                        updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, goal: e.target.value } })
                      }
                      className="text-sm resize-none"
                      rows={3}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Tools</Label>
                    <Select
                      value={typeof selectedStep.actionConfig?.tools === "string" ? (selectedStep.actionConfig.tools as string) : "read_only"}
                      onValueChange={(v) => updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, tools: v } })}
                    >
                      <SelectTrigger className="text-sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="read_only">Read-only investigator actions</SelectItem>
                        <SelectItem value="all">Read-only actions plus the capabilities granted below</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Grant the agent the power to</Label>
                    <div className="grid grid-cols-1 gap-1 text-sm">
                      {["create_ticket", "draft_response_playbook", "block_ip", "isolate_host", "agent_live_query", "run_playbook"].map((cap) => {
                        const current: string[] = Array.isArray(selectedStep.actionConfig?.grant) ? (selectedStep.actionConfig.grant as string[]) : [];
                        const on = current.includes(cap);
                        return (
                          <label key={cap} className="flex items-center gap-2">
                            <input
                              type="checkbox"
                              checked={on}
                              onChange={(e) =>
                                updateStep({
                                  ...selectedStep,
                                  actionConfig: {
                                    ...selectedStep.actionConfig,
                                    grant: e.target.checked ? [...current, cap] : current.filter((c) => c !== cap),
                                  },
                                })
                              }
                            />
                            <code>{cap}</code>
                          </label>
                        );
                      })}
                    </div>
                    <p className="text-[11px] text-muted-foreground">
                      Honoured only when this playbook <strong>requires approval</strong>, so a human approves the run that lets an
                      agent act. Otherwise the grants are refused, recorded in the output, and the agent runs read-only. Every granted
                      call is still verified through the Agent Identity Service.
                    </p>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    {([["maxSteps", "Max tool calls", 8], ["maxTokens", "Max tokens", 40000], ["maxSeconds", "Max seconds", 180]] as const).map(([key, label, dflt]) => (
                      <div key={key} className="space-y-1">
                        <Label className="text-xs text-muted-foreground">{label}</Label>
                        <Input
                          type="number"
                          min={1}
                          value={(selectedStep.actionConfig?.[key] as number | string) ?? dflt}
                          onChange={(e) =>
                            updateStep({
                              ...selectedStep,
                              actionConfig: { ...selectedStep.actionConfig, [key]: e.target.value === "" ? undefined : Number(e.target.value) },
                            })
                          }
                          className="text-sm"
                        />
                      </div>
                    ))}
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Guidance for the agent (optional)</Label>
                    <Textarea
                      placeholder="e.g. Treat 10.9.0.0/16 as the scanner range; open a ticket only for confirmed intrusions."
                      value={(selectedStep.actionConfig?.instructions as string) ?? ""}
                      onChange={(e) =>
                        updateStep({ ...selectedStep, actionConfig: { ...selectedStep.actionConfig, instructions: e.target.value } })
                      }
                      className="text-sm resize-none"
                      rows={2}
                    />
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    Runs on the model assigned to the <strong>agent_run</strong> task; every turn is budget-checked and recorded like
                    any other AI call, and the run stops at the first cap it hits. Later steps read <code>agent.status</code>,{" "}
                    <code>agent.result.summary</code>, <code>agent.result.verdict</code> and <code>agent.steps</code>.
                  </p>
                </>
              )}

              {selectedStep.actionType === "send_notification" && (
                <>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Recipient</Label>
                    <Input
                      placeholder="e.g. soc@company.com"
                      value={(selectedStep.actionConfig?.recipient as string) ?? ""}
                      onChange={(e) =>
                        updateStep({
                          ...selectedStep,
                          actionConfig: { ...selectedStep.actionConfig, recipient: e.target.value },
                        })
                      }
                      className="text-sm"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Message Template</Label>
                    <Textarea
                      placeholder="Alert triggered: {{triggerData.title}}"
                      value={(selectedStep.actionConfig?.message as string) ?? ""}
                      onChange={(e) =>
                        updateStep({
                          ...selectedStep,
                          actionConfig: { ...selectedStep.actionConfig, message: e.target.value },
                        })
                      }
                      className="text-sm resize-none"
                      rows={3}
                    />
                  </div>
                </>
              )}

              {selectedStep.actionType === "condition" && (
                <>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Field</Label>
                    <Input
                      placeholder="e.g. alert.severity"
                      value={(selectedStep.actionConfig?.field as string) ?? ""}
                      onChange={(e) =>
                        updateStep({
                          ...selectedStep,
                          actionConfig: { ...selectedStep.actionConfig, field: e.target.value },
                        })
                      }
                      className="text-sm"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Operator</Label>
                    <Select
                      value={(selectedStep.actionConfig?.operator as string) ?? "equals"}
                      onValueChange={(v) =>
                        updateStep({
                          ...selectedStep,
                          actionConfig: { ...selectedStep.actionConfig, operator: v },
                        })
                      }
                    >
                      <SelectTrigger className="text-sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {["equals", "not_equals", "contains", "greater_than", "less_than"].map((op) => (
                          <SelectItem key={op} value={op}>
                            {op.replace("_", " ")}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs text-muted-foreground">Value</Label>
                    <Input
                      placeholder="e.g. critical"
                      value={(selectedStep.actionConfig?.value as string) ?? ""}
                      onChange={(e) =>
                        updateStep({
                          ...selectedStep,
                          actionConfig: { ...selectedStep.actionConfig, value: e.target.value },
                        })
                      }
                      className="text-sm"
                    />
                  </div>
                </>
              )}

              <PlaybookStepBasics step={selectedStep} onChange={updateStep} />

              {(selectedStep.actionType === "run_script" ||
                selectedStep.actionType === "api_call") && (
                <div className="space-y-2">
                  <Label className="text-xs text-muted-foreground">
                    {selectedStep.actionType === "run_script" ? "Script Path" : "Endpoint URL"}
                  </Label>
                  <Input
                    placeholder={
                      selectedStep.actionType === "run_script"
                        ? "/opt/scripts/response.sh"
                        : "https://api.example.com/v1/action"
                    }
                    value={(selectedStep.actionConfig?.target as string) ?? ""}
                    onChange={(e) =>
                      updateStep({
                        ...selectedStep,
                        actionConfig: { ...selectedStep.actionConfig, target: e.target.value },
                      })
                    }
                    className="text-sm"
                  />
                </div>
              )}

              <div className="space-y-2">
                <Label className="text-xs text-muted-foreground">Timeout (seconds)</Label>
                <NumberInput
                  min={1}
                  value={selectedStep.timeoutSeconds}
                  onValueChange={(v) =>
                    updateStep({ ...selectedStep, timeoutSeconds: v })
                  }
                  fallback={60}
                  className="text-sm"
                />
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div className="space-y-1">
                  <Label className="text-xs text-muted-foreground">On Success</Label>
                  <Select
                    value={selectedStep.onSuccess}
                    onValueChange={(v) => updateStep({ ...selectedStep, onSuccess: v })}
                  >
                    <SelectTrigger className="text-xs h-8">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {["continue", "stop", "skip_next"].map((v) => (
                        <SelectItem key={v} value={v} className="text-xs">
                          {v.replace("_", " ")}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label className="text-xs text-muted-foreground">On Failure</Label>
                  <Select
                    value={selectedStep.onFailure}
                    onValueChange={(v) => updateStep({ ...selectedStep, onFailure: v })}
                  >
                    <SelectTrigger className="text-xs h-8">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {["stop", "continue", "retry"].map((v) => (
                        <SelectItem key={v} value={v} className="text-xs">
                          {v}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <Button
                size="sm"
                variant="destructive"
                className="w-full mt-2"
                onClick={() => handleDeleteNode(`step-${selectedStep.id}`)}
              >
                <Trash2 className="h-3 w-3 mr-1" />
                Delete Step
              </Button>
            </CardContent>
          </Card>
        </div>
      ) : (
        <div className="w-72 flex-shrink-0">
          <Card className="bg-muted/30 border-dashed">
            <CardContent className="flex flex-col items-center justify-center py-12 text-center text-muted-foreground dark:text-muted-foreground">
              <LayoutDashboard className="h-10 w-10 mb-3 opacity-30" />
              <p className="text-sm font-medium">Click a node</p>
              <p className="text-xs mt-1">Select any step node to inspect and edit its properties</p>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

// ── Custom playbook icons ────────────────────────────────────────────────────
// Upload a small image (png/jpeg/gif/webp/svg, ≤100KB) stored as a data-URL on
// the playbook row; the server validates the same contract. Rendered via
// <img src>, where SVG cannot execute script.
const ICON_MAX_BYTES = 100 * 1024;
const ICON_TYPES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml"]);

function PlaybookIconUpload({ value, onChange }: { value: string | null | undefined; onChange: (dataUrl: string | null) => void }) {
  const { toast } = useToast();
  const inputRef = useRef<HTMLInputElement>(null);
  return (
    <div className="flex items-center gap-3">
      {value ? (
        <img src={value} alt="Playbook icon" className="h-10 w-10 rounded-md object-contain border bg-background" />
      ) : (
        <div className="h-10 w-10 rounded-md border flex items-center justify-center bg-muted/50">
          <Zap className="h-5 w-5 text-muted-foreground" />
        </div>
      )}
      <input
        ref={inputRef}
        type="file"
        accept={Array.from(ICON_TYPES).join(",")}
        className="hidden"
        onChange={(e) => {
          const file = e.target.files?.[0];
          e.target.value = "";
          if (!file) return;
          if (!ICON_TYPES.has(file.type)) {
            toast({ title: "Unsupported image type", description: "Use PNG, JPEG, GIF, WebP, or SVG.", variant: "destructive" });
            return;
          }
          if (file.size > ICON_MAX_BYTES) {
            toast({ title: "Icon too large", description: "Keep icons under 100KB.", variant: "destructive" });
            return;
          }
          const reader = new FileReader();
          reader.onload = () => onChange(String(reader.result));
          reader.readAsDataURL(file);
        }}
      />
      <Button type="button" size="sm" variant="outline" onClick={() => inputRef.current?.click()}>
        <Upload className="h-3.5 w-3.5 mr-1" /> {value ? "Replace Icon" : "Upload Icon"}
      </Button>
      {value && (
        <Button type="button" size="sm" variant="ghost" onClick={() => onChange(null)}>
          <X className="h-3.5 w-3.5 mr-1" /> Remove
        </Button>
      )}
    </div>
  );
}

// ── AI refinement of an existing playbook ────────────────────────────────────
// "Add a Slack notification after containment", "gate the block behind an
// approval", … The server sends the model the CURRENT definition with secrets
// masked, validates the result like generation, and applying disables the
// playbook for re-review.
function AiRefinePlaybookDialog({ playbook }: { playbook: Playbook }) {
  const [open, setOpen] = useState(false);
  const [instruction, setInstruction] = useState("");
  const [draft, setDraft] = useState<AiDraft | null>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const refineMutation = useMutation({
    mutationFn: (body: { instruction: string; apply?: boolean; draft?: { playbook: AiDraft["playbook"]; steps: AiDraft["steps"]; explanation?: string } }) =>
      apiJson<AiDraft & { applied?: boolean }>(`/api/soar/playbooks/${playbook.id}/ai-refine`, "POST", body),
    onSuccess: (data) => {
      if ((data as any).applied) {
        queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
        queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks", playbook.id, "steps"] });
        toast({ title: "Changes applied", description: "The playbook was updated and disabled — review, then re-enable it." });
        setOpen(false);
        setDraft(null);
        setInstruction("");
      } else {
        setDraft(data);
      }
    },
    onError: (e: any) => toast({
      title: "Refinement failed",
      description: e?.message || "Check that a model is assigned to Rule Generation on the AI Task Assignments page.",
      variant: "destructive",
    }),
  });

  const busy = refineMutation.isPending;

  return (
    <Dialog open={open} onOpenChange={(v) => { setOpen(v); if (!v) setDraft(null); }}>
      <DialogTrigger asChild>
        <Button
          size="sm"
          variant="ghost"
          aria-label={`Refine ${playbook.name} with AI`}
          title="Refine with AI — describe a change and preview the updated steps"
        >
          <Sparkles className="h-4 w-4" />
        </Button>
      </DialogTrigger>
      <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Sparkles className="h-5 w-5" />
            Refine "{playbook.name}" with AI
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-4 mt-2">
          <div className="space-y-2">
            <Label>Describe the change</Label>
            <Textarea
              rows={3}
              placeholder="e.g., After the block step, also add the IP to the watchlist and send a Slack notification with the enrichment details."
              value={instruction}
              onChange={(e) => setInstruction(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              The model sees the current steps with any secrets masked. Applying a change disables the playbook until you review and re-enable it.
            </p>
          </div>
          <Button onClick={() => refineMutation.mutate({ instruction })} disabled={instruction.trim().length < 5 || busy}>
            {busy && !draft ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Sparkles className="h-4 w-4 mr-2" />}
            {draft ? "Regenerate Preview" : "Preview Changes"}
          </Button>

          {draft && (
            <div className="border rounded-lg p-4 space-y-3 bg-muted/30">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="font-semibold">{draft.playbook.name}</p>
                  <p className="text-sm text-muted-foreground">{draft.playbook.description}</p>
                </div>
                {draft.playbook.requiresApproval && (
                  <Badge variant="outline" className="border-amber-500 text-amber-600 dark:text-amber-400 shrink-0">Approval required</Badge>
                )}
              </div>
              {draft.warnings.length > 0 && (
                <div className="text-xs space-y-1">
                  {draft.warnings.map((w, i) => (
                    <p key={i} className="flex items-start gap-1 text-amber-600 dark:text-amber-400">
                      <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" /> {w}
                    </p>
                  ))}
                </div>
              )}
              <div className="space-y-2">
                {draft.steps.map((s) => (
                  <div key={s.stepOrder} className="flex items-start gap-3 text-sm border rounded-md px-3 py-2 bg-background">
                    <span className="font-mono text-xs text-muted-foreground mt-0.5">{s.stepOrder}</span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-medium">{s.name}</span>
                        <Badge variant="secondary" className="text-xs">{humanizeEnum(s.actionType)}</Badge>
                      </div>
                      {s.description && <p className="text-xs text-muted-foreground">{s.description}</p>}
                    </div>
                  </div>
                ))}
              </div>
              {draft.explanation && <p className="text-xs text-muted-foreground border-t pt-2">{draft.explanation}</p>}
              <Button
                className="w-full"
                onClick={() => refineMutation.mutate({
                  instruction,
                  apply: true,
                  // Pass back the previewed draft so the server applies exactly
                  // what's on screen (re-validated, no second model call).
                  draft: { playbook: draft.playbook, steps: draft.steps, explanation: draft.explanation },
                })}
                disabled={busy}
              >
                {busy ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Save className="h-4 w-4 mr-2" />}
                Apply Changes (playbook disables for review)
              </Button>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

// ── Version history ──────────────────────────────────────────────────────────
// Snapshots recorded server-side after every meaningful mutation (create,
// edits, step edits, AI generate/refine, revert). Revert restores a snapshot
// verbatim and appends a new version — history is never rewritten.
const CHANGE_SOURCE_LABEL: Record<string, string> = {
  create: "Created",
  edit: "Edited",
  steps_edit: "Steps edited",
  ai_generate: "AI generated",
  ai_refine: "AI refined",
  revert: "Reverted",
};

function PlaybookHistoryDialog({ playbook }: { playbook: Playbook }) {
  const [open, setOpen] = useState(false);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: versions = [], isLoading } = useQuery<Array<{
    version: number; changeSource: string; createdAt: string | null; name: string; stepCount: number; isEnabled: boolean;
  }>>({
    queryKey: ["/api/soar/playbooks", playbook.id, "versions"],
    enabled: open,
  });

  const revertMutation = useMutation({
    mutationFn: (version: number) => apiJson(`/api/soar/playbooks/${playbook.id}/revert`, "POST", { version }),
    onSuccess: (_d, version) => {
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks", playbook.id, "steps"] });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks", playbook.id, "versions"] });
      toast({ title: `Reverted to version ${version}`, description: "The restored state was recorded as a new version." });
    },
    onError: (e: any) => toast({ title: "Revert failed", description: e?.message || "Operation failed", variant: "destructive" }),
  });

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="ghost" aria-label={`Version history for ${playbook.name}`} title="Version history — every edit and AI refinement, revertible">
          <History className="h-4 w-4" />
        </Button>
      </DialogTrigger>
      <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <History className="h-5 w-5" />
            Version History — {playbook.name}
          </DialogTitle>
        </DialogHeader>
        {isLoading ? (
          <p className="text-sm text-muted-foreground py-4">Loading history…</p>
        ) : versions.length === 0 ? (
          <p className="text-sm text-muted-foreground py-4">
            No versions recorded yet — history starts with the next edit.
          </p>
        ) : (
          <div className="space-y-2 mt-2">
            {versions.map((v, i) => (
              <div key={v.version} className="flex items-center justify-between border rounded-md px-3 py-2 text-sm">
                <div className="flex items-center gap-3 min-w-0">
                  <span className="font-mono text-xs text-muted-foreground shrink-0">v{v.version}</span>
                  <Badge variant="secondary" className="text-xs shrink-0">{CHANGE_SOURCE_LABEL[v.changeSource] ?? v.changeSource}</Badge>
                  <div className="min-w-0">
                    <p className="truncate font-medium">{v.name}</p>
                    <p className="text-xs text-muted-foreground">
                      {v.stepCount} step{v.stepCount === 1 ? "" : "s"} · {v.isEnabled ? "enabled" : "disabled"}
                      {v.createdAt && !isNaN(new Date(v.createdAt).getTime()) ? ` · ${formatDateTime(v.createdAt)}` : ""}
                    </p>
                  </div>
                </div>
                {i === 0 ? (
                  <Badge variant="outline" className="text-xs shrink-0">Current</Badge>
                ) : (
                  <Button
                    size="sm"
                    variant="outline"
                    className="shrink-0"
                    disabled={revertMutation.isPending}
                    onClick={() => revertMutation.mutate(v.version)}
                    title={`Restore version ${v.version} exactly as it was (including its enabled state)`}
                  >
                    Revert
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

// ── AI run summary ───────────────────────────────────────────────────────────
function ExecutionSummaryButton({ executionId }: { executionId: string }) {
  const [summary, setSummary] = useState<{ text: string; modelUsed?: string } | null>(null);
  const [open, setOpen] = useState(false);
  const { toast } = useToast();
  const summarizeMutation = useMutation({
    mutationFn: () => apiJson<{ summary: string; modelUsed?: string }>(`/api/soar/executions/${executionId}/summarize`, "POST", {}),
    onSuccess: (d) => { setSummary({ text: d.summary, modelUsed: d.modelUsed }); setOpen(true); },
    onError: (e: any) => toast({ title: "Summary failed", description: e?.message || "Check the incident_response model assignment.", variant: "destructive" }),
  });
  return (
    <>
      <Button
        size="sm"
        variant="ghost"
        disabled={summarizeMutation.isPending}
        onClick={() => (summary ? setOpen(true) : summarizeMutation.mutate())}
        title="AI summary of this run — what happened, what was enforced, recommended follow-up"
      >
        {summarizeMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2"><Sparkles className="h-5 w-5" /> Run Summary</DialogTitle>
          </DialogHeader>
          <p className="text-sm whitespace-pre-wrap">{summary?.text}</p>
          {summary?.modelUsed && <p className="text-[11px] text-muted-foreground">Generated by {summary.modelUsed}</p>}
        </DialogContent>
      </Dialog>
    </>
  );
}

// ── Analyst feedback on the AI steps of a run ────────────────────────────────
// A finished run's ai_triage / ai_investigate / ai_agent steps, each with its
// verdict or summary and Right / Partly / Wrong. The rating is stored against
// the step (subjectType + subjectId on POST /api/ai/harness/feedback) and joins
// the tenant's AI feedback, which the harness turns into model-routing
// recommendations. An ai_agent step is rated by its runId, the same subject an
// API or MCP caller rates, so one run has one record wherever it was judged.
type AiStepKind = "ai_triage" | "ai_investigate" | "ai_agent";
type FeedbackSubjectType = "ai_triage" | "ai_investigate" | "agent_run";
interface ReviewableStep {
  index: number;
  name: string;
  kind: AiStepKind;
  subjectType: FeedbackSubjectType;
  subjectId: string;
  headline: string;
  detail: string;
}
interface FeedbackRow {
  id: string;
  rating: string;
  notes?: string | null;
  subjectType?: string | null;
  subjectId?: string | null;
  createdAt?: string | null;
}
const RATING_LABEL: Record<string, string> = { correct: "Right", partial: "Partly right", incorrect: "Wrong" };

/** The AI steps of an execution log, read defensively: the log is untyped jsonb. */
function reviewableSteps(executionId: string, log: unknown): ReviewableStep[] {
  const holder = log as { steps?: unknown } | null | undefined;
  const arr: unknown[] = Array.isArray(log) ? log : Array.isArray(holder?.steps) ? (holder!.steps as unknown[]) : [];
  const str = (v: unknown): string => (typeof v === "string" ? v : "");
  const out: ReviewableStep[] = [];
  arr.forEach((entry, index) => {
    const s = entry as { stepName?: unknown; output?: Record<string, unknown> | null } | null;
    const o = s?.output ?? null;
    const kind = o?.aiStep;
    if (kind !== "ai_triage" && kind !== "ai_investigate" && kind !== "ai_agent") return;
    const result = (o?.result ?? null) as Record<string, unknown> | null;
    let headline: string;
    let detail: string;
    if (kind === "ai_triage") {
      const confidence = o?.confidence;
      const conf = typeof confidence === "number" ? ` · ${Math.round(confidence * 100)}% confidence` : "";
      headline = `${str(o?.verdict) || "no verdict"}${conf}${o?.decision ? ` → ${str(o.decision)}` : ""}`;
      detail = str(o?.summary);
    } else if (kind === "ai_investigate") {
      const runs = o?.actionsRun;
      headline = `${Array.isArray(runs) ? runs.length : 0} action(s) run${o?.model ? ` · ${str(o.model)}` : ""}`;
      detail = str(o?.summary);
    } else {
      headline = `${str(o?.status) || "unknown"}${result?.verdict ? ` · ${str(result.verdict)}` : ""}${o?.stoppedBecause ? ` — ${str(o.stoppedBecause)}` : ""}`;
      detail = str(result?.summary);
    }
    const subjectType: FeedbackSubjectType = kind === "ai_agent" ? "agent_run" : kind;
    const runId = o?.runId;
    const subjectId = kind === "ai_agent" && typeof runId === "string" && runId ? runId : `${executionId}:${index}`;
    out.push({ index, name: str(s?.stepName) || `Step ${index + 1}`, kind, subjectType, subjectId, headline, detail });
  });
  return out;
}

function AiStepReviewButton({ executionId }: { executionId: string }) {
  const [open, setOpen] = useState(false);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const { toast } = useToast();
  const queryClient = useQueryClient();
  // The (potentially large) executionLog loads only when the dialog opens.
  const { data: detail, isLoading } = useQuery<{ executionLog?: unknown }>({
    queryKey: [`/api/soar/executions/${executionId}`],
    queryFn: () => apiJson<{ executionLog?: unknown }>(`/api/soar/executions/${executionId}`),
    enabled: open,
  });
  const steps = useMemo(() => reviewableSteps(executionId, detail?.executionLog), [executionId, detail]);
  const subjectKey = steps.map((s) => `${s.subjectType}:${s.subjectId}`).join(",");
  const { data: feedback = [] } = useQuery<FeedbackRow[]>({
    queryKey: ["/api/ai/harness/feedback/by-subject", subjectKey],
    queryFn: async () => {
      const byType = new Map<FeedbackSubjectType, string[]>();
      for (const s of steps) byType.set(s.subjectType, [...(byType.get(s.subjectType) ?? []), s.subjectId]);
      const pages = await Promise.all([...byType].map(([type, ids]) =>
        apiJson<FeedbackRow[]>(`/api/ai/harness/feedback/by-subject?type=${type}&id=${encodeURIComponent(ids.join(","))}`)));
      return pages.flat();
    },
    enabled: open && steps.length > 0,
  });
  const rate = useMutation({
    mutationFn: (v: { step: ReviewableStep; rating: "correct" | "partial" | "incorrect" }) =>
      apiJson("/api/ai/harness/feedback", "POST", {
        subjectType: v.step.subjectType, subjectId: v.step.subjectId, rating: v.rating,
        notes: notes[v.step.subjectId]?.trim() || undefined,
      }),
    onSuccess: (_d, v) => {
      void queryClient.invalidateQueries({ queryKey: ["/api/ai/harness/feedback/by-subject", subjectKey] });
      toast({ title: `Recorded: ${RATING_LABEL[v.rating]}`, description: "Your rating joins this tenant's AI feedback and its model-routing recommendations." });
    },
    onError: (e: any) => toast({ title: "Rating failed", description: e?.message || "Could not record the rating.", variant: "destructive" }),
  });
  const latestFor = (s: ReviewableStep): FeedbackRow | null =>
    feedback.find((f) => f.subjectType === s.subjectType && f.subjectId === s.subjectId) ?? null;
  return (
    <>
      <Button
        size="sm"
        variant="ghost"
        onClick={() => setOpen(true)}
        title="Review AI steps — say whether each AI verdict in this run was right"
        data-testid={`review-ai-steps-${executionId}`}
      >
        <ThumbsUp className="h-4 w-4" />
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2"><Sparkles className="h-5 w-5" /> Review AI steps</DialogTitle>
          </DialogHeader>
          {isLoading && <p className="text-sm text-muted-foreground">Loading the run…</p>}
          {!isLoading && steps.length === 0 && (
            <p className="text-sm text-muted-foreground">
              This run has no AI step to review. An <code>ai_triage</code>, <code>ai_investigate</code> or <code>ai_agent</code> step would appear here with its verdict.
            </p>
          )}
          <div className="space-y-3">
            {steps.map((s) => {
              const latest = latestFor(s);
              const busy = rate.isPending && rate.variables?.step.subjectId === s.subjectId;
              return (
                <div key={s.subjectId} className="rounded border p-3 space-y-2" data-testid={`ai-step-review-${s.index}`}>
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-medium text-sm truncate">[{s.index + 1}] {s.name}</div>
                    <Badge variant="outline" className="font-mono text-xs">{s.kind}</Badge>
                  </div>
                  <p className="text-sm">{s.headline}</p>
                  {s.detail && (
                    <p className="text-xs text-muted-foreground whitespace-pre-wrap">{s.detail.length > 600 ? `${s.detail.slice(0, 600)}…` : s.detail}</p>
                  )}
                  <Textarea
                    rows={2}
                    placeholder="What was right or wrong (optional)"
                    value={notes[s.subjectId] ?? ""}
                    onChange={(e) => setNotes((n) => ({ ...n, [s.subjectId]: e.target.value }))}
                    className="text-sm"
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <Button size="sm" variant="outline" disabled={busy} onClick={() => rate.mutate({ step: s, rating: "correct" })} data-testid={`rate-correct-${s.index}`}>
                      <ThumbsUp className="h-4 w-4 mr-1" /> Right
                    </Button>
                    <Button size="sm" variant="outline" disabled={busy} onClick={() => rate.mutate({ step: s, rating: "partial" })} data-testid={`rate-partial-${s.index}`}>
                      <AlertTriangle className="h-4 w-4 mr-1" /> Partly
                    </Button>
                    <Button size="sm" variant="outline" disabled={busy} onClick={() => rate.mutate({ step: s, rating: "incorrect" })} data-testid={`rate-incorrect-${s.index}`}>
                      <ThumbsDown className="h-4 w-4 mr-1" /> Wrong
                    </Button>
                    {latest && (
                      <span className="text-xs text-muted-foreground" data-testid={`ai-step-rated-${s.index}`}>
                        Rated {RATING_LABEL[latest.rating] ?? latest.rating}
                        {latest.createdAt ? ` · ${relativeTime(new Date(latest.createdAt))}` : ""}
                        {latest.notes ? ` — ${latest.notes}` : ""}
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          <p className="text-[11px] text-muted-foreground">
            Ratings are stored against the step and join this tenant's AI feedback (AI Harness → recommendations).
          </p>
        </DialogContent>
      </Dialog>
    </>
  );
}

export default function SoarPlaybooksPage() {
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [isEditOpen, setIsEditOpen] = useState(false);
  const [selectedPlaybook, setSelectedPlaybook] = useState<Playbook | null>(null);
  const [editPlaybook, setEditPlaybook] = useState({
    name: "",
    description: "",
    category: "incident_response",
    triggerType: "manual",
    isEnabled: true,
    requiresApproval: false,
    priority: 5,
    icon: null as string | null,
    appliesToChildren: false,
    childMayDisable: false,
    triggerConditions: undefined as unknown,
    schedule: scheduleOf(null),
  });
  // The two propagation flags are optional on the form: a template copy and
  // the reset leave them unset (= off), the create dialog's switches set them.
  const [newPlaybook, setNewPlaybook] = useState<{
    name: string; description: string; category: string; triggerType: string; isEnabled: boolean; requiresApproval: boolean;
    priority: number; tags: string[]; icon: string | null; appliesToChildren?: boolean; childMayDisable?: boolean;
    triggerConditions?: unknown; schedule: { schedule: string; timezone: string };
  }>({
    name: "",
    description: "",
    category: "incident_response",
    triggerType: "manual",
    isEnabled: true,
    requiresApproval: false,
    priority: 5,
    tags: [] as string[],
    icon: null as string | null,
    schedule: scheduleOf(null),
  });
  // The propagation switches are offered only where they can reach something.
  const { hasDescendants } = usePropagationScope();
  // A child's opt-out of an inherited playbook (where the owner allows it).
  const optOutMutation = useMutation({
    mutationFn: async ({ id, optOut }: { id: string; optOut: boolean }) =>
      apiJson(`/api/soar/playbooks/${id}/opt-out`, optOut ? "POST" : "DELETE", optOut ? { reason: "opted out from the playbooks page" } : undefined),
    onSuccess: (_d, vars) => {
      void queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks/stats"] });
      toast({ title: vars.optOut ? "Opted out" : "Opted back in", description: vars.optOut ? "This inherited playbook no longer fires in your tenant." : "This inherited playbook fires in your tenant again." });
    },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Could not change the opt-out.", variant: "destructive" }),
  });
  // Visual builder state
  const [activeView, setActiveView] = useState<"list" | "visual">("list");
  const [builderPlaybook, setBuilderPlaybook] = useState<Playbook | null>(null);
  const [builderSteps, setBuilderSteps] = useState<PlaybookStep[]>([]);
  // The shipped pack is ~50 playbooks per tenant, so an unfiltered wall of
  // cards is unusable. These narrow the Playbooks tab.
  const [playbookSearch, setPlaybookSearch] = useState("");
  const [playbookCategoryFilter, setPlaybookCategoryFilter] = useState("all");
  const [playbookStatusFilter, setPlaybookStatusFilter] = useState("all");

  const { toast } = useToast();
  const queryClient = useQueryClient();

  // The list is searched, filtered and paged on the server. The bare route
  // answers the newest 200 per tenant, and this tab used to run its search
  // box and filters over that page in the browser — so a playbook beyond the
  // 200 was armed (the engine never consults the list) but nothing here could
  // find, toggle or disable it. The term is debounced; the previous rows stay
  // while the next search loads.
  const [debouncedPlaybookSearch, setDebouncedPlaybookSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedPlaybookSearch(playbookSearch.trim()), 300);
    return () => clearTimeout(t);
  }, [playbookSearch]);
  const {
    data: playbookPages, isLoading, isError: playbooksError, fetchNextPage, hasNextPage, isFetchingNextPage,
  } = useInfiniteQuery<{ items: Playbook[]; total: number }>({
    queryKey: ["/api/soar/playbooks", "paged", debouncedPlaybookSearch, playbookCategoryFilter, playbookStatusFilter],
    queryFn: async ({ pageParam }) => {
      const params = new URLSearchParams({ limit: String(PLAYBOOK_PAGE), offset: String(pageParam) });
      if (debouncedPlaybookSearch) params.set("search", debouncedPlaybookSearch);
      if (playbookCategoryFilter !== "all") params.set("category", playbookCategoryFilter);
      if (playbookStatusFilter !== "all") params.set("enabled", String(playbookStatusFilter === "enabled"));
      const res = await apiRequest(`/api/soar/playbooks?${params}`, "GET");
      const data = await res.json();
      const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
      return { items: Array.isArray(data) ? data : [], total: Number.isFinite(total) ? total : 0 };
    },
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((n, p) => n + p.items.length, 0);
      return last.items.length === PLAYBOOK_PAGE && loaded < last.total ? loaded : undefined;
    },
    placeholderData: (prev) => prev,
  });
  const playbooks = useMemo(() => playbookPages?.pages.flatMap((p) => p.items) ?? [], [playbookPages]);
  const playbooksTotal = playbookPages?.pages[0]?.total ?? playbooks.length;
  const playbookFiltersActive = debouncedPlaybookSearch !== "" || playbookCategoryFilter !== "all" || playbookStatusFilter !== "all";
  // The template library is estate-wide, not a page of the filtered list.
  const { data: templateRows = [] } = useQuery<Playbook[]>({
    queryKey: ["/api/soar/playbooks", "templates"],
    queryFn: () => apiJson<Playbook[]>("/api/soar/playbooks?template=true&limit=500"),
  });

  // The health strip is estate-wide and must NOT be folded over `playbooks` —
  // that list caps at 200 per tenant (createdAt DESC), so the counts topped out
  // there and the lifetime execution totals silently excluded every playbook
  // older than the 200 newest. Counted in SQL instead.
  const { data: pbStats } = useQuery<PlaybookStats>({
    queryKey: ["/api/soar/playbooks/stats"],
  });

  const { data: executionsData = [], isError: executionsError } = useQuery<Execution[]>({
    queryKey: ["/api/soar/executions"],
    // Poll: waiting_approval runs expire on the playbook's approval timeout,
    // so a pending approval must surface without a manual refresh.
    refetchInterval: 30000,
  });
  const executions = Array.isArray(executionsData) ? executionsData : [];

  // Load steps for builder playbook
  const { data: stepsData = [] } = useQuery<PlaybookStep[]>({
    queryKey: ["/api/soar/playbooks", builderPlaybook?.id, "steps"],
    queryFn: () =>
      builderPlaybook
        ? apiJson<PlaybookStep[]>(`/api/soar/playbooks/${builderPlaybook.id}/steps`)
        : Promise.resolve([]),
    enabled: !!builderPlaybook,
  });

  useEffect(() => {
    if (stepsData.length > 0 || builderPlaybook) {
      // Map the server's flat position_x/position_y columns into the nested
      // `position` shape the canvas reads (buildPlaybookGraph), so a saved layout
      // is restored on reload instead of snapping back to the default column.
      const mapped = (Array.isArray(stepsData) ? stepsData : []).map((s: any) =>
        (s.positionX != null && s.positionY != null)
          ? { ...s, position: { x: s.positionX, y: s.positionY } }
          : s);
      setBuilderSteps(mapped);
    }
  }, [stepsData, builderPlaybook]);

  const createMutation = useMutation({
    mutationFn: async (data: typeof newPlaybook) => apiJson("/api/soar/playbooks", "POST", withTrigger(data)),
    onSuccess: () => {
      toast({ title: "Playbook Created", description: "New playbook has been created successfully" });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
      setIsCreateOpen(false);
      setNewPlaybook({ name: "", description: "", category: "incident_response", triggerType: "manual", isEnabled: true, requiresApproval: false, priority: 5, tags: [], schedule: scheduleOf(null), icon: null });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || "Operation failed", variant: "destructive" });
    },
  });

  const executeMutation = useMutation({
    mutationFn: async (playbookId: string) => apiJson(`/api/soar/playbooks/${playbookId}/execute`, "POST", { triggerSource: "manual" }),
    onSuccess: (data: any) => {
      // The server answers an approval-gated playbook with a waiting_approval
      // row (201) and runs NOTHING until a different analyst approves it; the
      // immediate path answers 202 "started". Saying "started" for both told
      // an analyst who clicked Run on host isolation that the host was being
      // contained while the run sat in a queue.
      if (data?.status === "waiting_approval") {
        toast({
          title: "Playbook queued — awaiting approval",
          description: "Nothing has run yet. A different analyst must approve it under Executions before any action fires.",
        });
      } else {
        toast({ title: "Playbook Triggered", description: "Playbook execution has been started" });
      }
      queryClient.invalidateQueries({ queryKey: ["/api/soar/executions"] });
    },
    onError: (error: any) => {
      toast({ title: "Execution Failed", description: error?.message || "Operation failed", variant: "destructive" });
    },
  });

  // Approval workflow: requiresApproval playbooks (which every AI draft with
  // containment actions is forced to be) queue as waiting_approval — the
  // server enforces separation of duties (the requester cannot approve their
  // own run) and a compare-and-swap transition so a double-click can't fire
  // the actions twice. Approve resumes the run; Reject ends it.
  const approvalMutation = useMutation({
    mutationFn: async ({ id, status }: { id: string; status: "approved" | "rejected" }) =>
      apiJson(`/api/soar/executions/${id}`, "PATCH", { status }),
    onSuccess: (_data, vars) => {
      toast(vars.status === "approved"
        ? { title: "Execution approved", description: "The playbook is now running." }
        : { title: "Execution rejected", description: "The queued run will not execute." });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/executions"] });
    },
    onError: (error: any) => {
      toast({ title: "Approval action failed", description: error?.message || "Operation failed", variant: "destructive" });
    },
  });

  // Dry-run: walk the playbook against a real offense without side effects.
  // Lets content devs see exactly what each step would do (after template
  // substitution) before committing to enable the playbook for live alerts.
  const [dryRunResult, setDryRunResult] = useState<any | null>(null);
  const [dryRunOpen, setDryRunOpen] = useState(false);
  const dryRunMutation = useMutation({
    mutationFn: async ({ playbookId, offenseId }: { playbookId: string; offenseId?: string }) =>
      apiJson(`/api/soar/playbooks/${playbookId}/test`, "POST", { offenseId }),
    onSuccess: (data: any) => {
      setDryRunResult(data);
      setDryRunOpen(true);
      const unresolved = (data?.plan ?? []).reduce((n: number, s: any) => n + (s.unresolvedTemplates?.length ?? 0), 0);
      toast({
        title: `Dry-run resolved ${data?.stepCount ?? 0} step${data?.stepCount === 1 ? "" : "s"}`,
        description: unresolved > 0
          ? `${unresolved} template variable(s) left unresolved — check the plan.`
          : "All step templates resolved cleanly. Plan ready for review.",
      });
    },
    onError: (error: any) => {
      toast({ title: "Dry-run failed", description: error?.message || "Operation failed", variant: "destructive" });
    },
  });

  const toggleMutation = useMutation({
    mutationFn: async ({ id, isEnabled }: { id: string; isEnabled: boolean }) =>
      apiJson(`/api/soar/playbooks/${id}`, "PATCH", { isEnabled }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error.message || "Failed to toggle playbook", variant: "destructive" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => apiJson(`/api/soar/playbooks/${id}`, "DELETE"),
    onSuccess: () => {
      toast({ title: "Playbook Deleted" });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error.message || "Failed to delete playbook", variant: "destructive" });
    },
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: typeof editPlaybook }) =>
      apiJson(`/api/soar/playbooks/${id}`, "PATCH", withTrigger(data)),
    onSuccess: () => {
      toast({ title: "Playbook Updated", description: "Playbook saved successfully" });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
      setIsEditOpen(false);
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || "Operation failed", variant: "destructive" });
    },
  });

  // Save playbook + steps from visual builder
  const saveVisualMutation = useMutation({
    mutationFn: async () => {
      if (!builderPlaybook) throw new Error("No playbook selected");
      // Save metadata
      await apiJson(`/api/soar/playbooks/${builderPlaybook.id}`, "PATCH", {
        name: builderPlaybook.name,
        isEnabled: builderPlaybook.isEnabled,
      });
      // Delete steps that existed on the server but were removed locally
      // (compare originally-loaded stepsData to current builderSteps).
      // Without this, "delete a node" in the visual builder only updates
      // local state — the step stays on the server until the playbook
      // itself is deleted.
      const liveStepIds = new Set(builderSteps.map(s => s.id));
      const removed = (stepsData ?? []).filter(s => !liveStepIds.has(s.id));
      for (const step of removed) {
        await apiJson(
          `/api/soar/playbooks/${builderPlaybook.id}/steps/${step.id}`,
          "DELETE",
        );
      }
      // Upsert steps — POST each one that has a `new-` prefix id
      for (const step of builderSteps) {
        if (step.id.startsWith("new-")) {
          await apiJson(`/api/soar/playbooks/${builderPlaybook.id}/steps`, "POST", {
            name: step.name,
            description: step.description,
            actionType: step.actionType,
            actionConfig: step.actionConfig,
            stepOrder: step.stepOrder,
            onSuccess: step.onSuccess,
            onFailure: step.onFailure,
            timeoutSeconds: step.timeoutSeconds,
            // Persist the dragged canvas coordinates so the layout survives reload.
            positionX: step.position?.x,
            positionY: step.position?.y,
          });
        } else {
          await apiJson(
            `/api/soar/playbooks/${builderPlaybook.id}/steps/${step.id}`,
            "PATCH",
            {
              name: step.name,
              description: step.description,
              actionType: step.actionType,
              actionConfig: step.actionConfig,
              stepOrder: step.stepOrder,
              onSuccess: step.onSuccess,
              onFailure: step.onFailure,
              timeoutSeconds: step.timeoutSeconds,
              positionX: step.position?.x,
              positionY: step.position?.y,
            },
          );
        }
      }
    },
    onSuccess: () => {
      toast({ title: "Playbook Saved", description: "Visual builder changes have been saved" });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
      if (builderPlaybook) {
        queryClient.invalidateQueries({
          queryKey: ["/api/soar/playbooks", builderPlaybook.id, "steps"],
        });
      }
    },
    onError: (error: any) => {
      toast({ title: "Save Failed", description: error?.message || "Operation failed", variant: "destructive" });
    },
  });

  const getStatusColor = (status: string) => {
    switch (status) {
      case "completed": return "bg-green-100 text-green-800 dark:bg-green-900/20 dark:text-green-300";
      case "completed_with_errors": return "bg-amber-100 text-amber-800 dark:bg-amber-900/20 dark:text-amber-300";
      case "running": return "bg-blue-100 text-blue-800 dark:bg-blue-900/20 dark:text-blue-300";
      case "failed": return "bg-red-100 text-red-800 dark:bg-red-900/20 dark:text-red-300";
      case "waiting_approval": return "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/20 dark:text-yellow-300";
      default: return "bg-muted text-muted-foreground";
    }
  };

  // Every branch needs a dark variant. The old default was
  // a light gray-100/gray-800 pair with only a dark text variant: the background
  // stayed light while the text turned light too, so the badge was unreadable —
  // and since only five categories were mapped, that hit twenty of the twenty-
  // five categories the shipped pack actually uses.
  const getCategoryColor = (category: string) => {
    const tone = CATEGORY_TONE[category] ?? "slate";
    return CATEGORY_TONE_CLASS[tone];
  };

  // Pending approvals surface FIRST — a queued containment action waiting on a
  // human should never hide below ten newer completed runs (it also expires on
  // the playbook's approval timeout, so burying it means losing the window).
  // The approval queue is its own fetch, filtered on the server: the default
  // list is the newest 500 runs, and a waiting_approval run pushed past 500
  // newer automated runs vanished from this section until it expired.
  const { data: waitingData = [] } = useQuery<Execution[]>({
    queryKey: ["/api/soar/executions", "waiting_approval"],
    queryFn: () => apiJson<Execution[]>("/api/soar/executions?status=waiting_approval"),
    refetchInterval: 30_000,
  });
  const pendingApprovals = Array.isArray(waitingData) ? waitingData : [];
  const recentExecutions = [
    ...pendingApprovals,
    ...executions.filter((e) => e.status !== "waiting_approval"),
  ].slice(0, Math.max(10, pendingApprovals.length + 5));
  // Row density. Persisted per browser: an operator who works this page daily
  // sets it once. localStorage can throw (blocked storage, sandboxed embeds).
  const [density, setDensity] = useState<"comfortable" | "compact">(() => {
    try { return localStorage.getItem("soar-density") === "compact" ? "compact" : "comfortable"; }
    catch { return "comfortable"; }
  });
  useEffect(() => {
    try { localStorage.setItem("soar-density", density); } catch { /* storage unavailable */ }
  }, [density]);
  // Every number in the health strip comes from the SQL-counted stats above;
  // deliberately not recomputed from the loaded page so the capped fold cannot
  // creep back in.
  const totalExecutions = pbStats?.totalExecutions;
  // A plain number, not number|undefined: the tone/icon expressions below are
  // pinned verbatim by tests/soar-console-ui.test.ts, which guards a real defect
  // — a constant green CheckCircle sitting beside "22%". Widening the type made
  // those expressions read `(successRate ?? 0) >= 80` and the pin stopped
  // matching. The displayed VALUE is still guarded on `pbStats` below, so a
  // dash shows while the count is unknown rather than a plausible 0%.
  const successRate = pbStats?.successRate ?? 0;
  const templateCount = pbStats?.templates;
  const disabledCount = pbStats?.disabled;
  const neverRunCount = pbStats?.neverRun;
  const failedExecutions = pbStats?.totalFailures;

  // Every playbook the SOAR engine can execute must be listed here. The engine
  // does not consult isTemplate before running a playbook, so hiding template-
  // flagged rows from this tab left armed automation (isolate_host, block_ip,
  // disable_user) running with no way for an operator to see or disable it.
  // The search, category and state filters are applied by the route (see the
  // paged query above), so what is loaded is what is shown.
  const visiblePlaybooks = playbooks;
  const templatePlaybooks = templateRows.filter((p) => p.isTemplate);
  // Offer the categories that actually occur, not just the five authoring
  // choices — otherwise most of the shipped pack is unfilterable.
  const categoryOptions = Array.from(new Set([...(pbStats?.categories ?? []), ...playbooks.map((p) => p.category)].filter(Boolean)))
    .sort((a, b) => categoryLabel(a).localeCompare(categoryLabel(b)));

  const openVisualBuilder = (playbook: Playbook) => {
    setBuilderPlaybook(playbook);
    setBuilderSteps([]);
    setActiveView("visual");
  };

  return (
    <RoleGuard minimum="content_developer" fallback="page">
    <div>
      <SIEMNavigation
        title="SOAR Playbooks"
        icon={Zap}
        backTo="/"
      />

      <PageContainer>
        <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
          <div className="min-w-0">
            <h2 className="text-xl font-semibold tracking-tight">Security Orchestration &amp; Automated Response</h2>
            <p className="text-sm text-muted-foreground">Create and manage automated response playbooks for security incidents</p>
          </div>
          <div className="flex items-center gap-2">
          <AiPlaybookGenerateDialog />
          <Dialog open={isCreateOpen} onOpenChange={setIsCreateOpen}>
            <DialogTrigger asChild>
              <Button>
                <Plus className="h-4 w-4 mr-2" />
                Create Playbook
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-2xl">
              <DialogHeader>
                <DialogTitle>Create New Playbook</DialogTitle>
              </DialogHeader>
              <div className="space-y-4 mt-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Playbook Name</Label>
                    <Input
                      placeholder="e.g., Block Malicious IP"
                      value={newPlaybook.name}
                      onChange={(e) => setNewPlaybook({ ...newPlaybook, name: e.target.value })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Category</Label>
                    <Select value={newPlaybook.category} onValueChange={(v) => setNewPlaybook({ ...newPlaybook, category: v })}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {playbookCategories.map((cat) => (
                          <SelectItem key={cat.value} value={cat.value}>{cat.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <div className="space-y-2">
                  <Label>Description</Label>
                  <Textarea
                    placeholder="Describe what this playbook does..."
                    value={newPlaybook.description}
                    onChange={(e) => setNewPlaybook({ ...newPlaybook, description: e.target.value })}
                  />
                </div>
                <div className="space-y-2">
                  <Label>Custom Icon (optional)</Label>
                  <PlaybookIconUpload value={newPlaybook.icon} onChange={(icon) => setNewPlaybook({ ...newPlaybook, icon })} />
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Trigger Type</Label>
                    <Select value={newPlaybook.triggerType} onValueChange={(v) => setNewPlaybook({ ...newPlaybook, triggerType: v })}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {triggerTypes.map((t) => (
                          <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label>Priority (1-10)</Label>
                    <NumberInput
                      min={1}
                      max={10}
                      value={newPlaybook.priority}
                      onValueChange={(v) => setNewPlaybook({ ...newPlaybook, priority: v })}
                      fallback={5}
                    />
                  </div>
                </div>
                {newPlaybook.triggerType === "scheduled" && (
                  <PlaybookScheduleEditor idPrefix="new-playbook" value={newPlaybook.schedule}
                    onChange={(schedule) => setNewPlaybook({ ...newPlaybook, schedule })} />
                )}
                <div className="flex items-center space-x-4">
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={newPlaybook.isEnabled}
                      onCheckedChange={(v) => setNewPlaybook({ ...newPlaybook, isEnabled: v })}
                    />
                    <Label>Enabled</Label>
                  </div>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={newPlaybook.requiresApproval}
                      onCheckedChange={(v) => setNewPlaybook({ ...newPlaybook, requiresApproval: v })}
                    />
                    <Label>Require Approval</Label>
                  </div>
                </div>
                {hasDescendants && (
                  <PropagationSwitches kind="playbook" idPrefix="new-playbook" value={{ appliesToChildren: newPlaybook.appliesToChildren ?? false, childMayDisable: newPlaybook.childMayDisable ?? false }}
                    onChange={(next) => setNewPlaybook({ ...newPlaybook, ...next })} />
                )}
                <Button
                  onClick={() => createMutation.mutate(newPlaybook)}
                  disabled={!newPlaybook.name || createMutation.isPending || triggerProblem(newPlaybook.triggerType, newPlaybook.schedule) !== null}
                  className="w-full"
                >
                  {createMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Plus className="h-4 w-4 mr-2" />}
                  Create Playbook
                </Button>
              </div>
            </DialogContent>
          </Dialog>
          </div>
        </div>

        {/* Edit Playbook Dialog */}
        <Dialog open={isEditOpen} onOpenChange={setIsEditOpen}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle>Edit Playbook</DialogTitle>
            </DialogHeader>
            <div className="space-y-4 mt-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label>Playbook Name</Label>
                  <Input
                    placeholder="e.g., Block Malicious IP"
                    value={editPlaybook.name}
                    onChange={(e) => setEditPlaybook({ ...editPlaybook, name: e.target.value })}
                  />
                </div>
                <div className="space-y-2">
                  <Label>Category</Label>
                  <Select value={editPlaybook.category} onValueChange={(v) => setEditPlaybook({ ...editPlaybook, category: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {playbookCategories.map((cat) => (
                        <SelectItem key={cat.value} value={cat.value}>{cat.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div className="space-y-2">
                <Label>Description</Label>
                <Textarea
                  placeholder="Describe what this playbook does..."
                  value={editPlaybook.description}
                  onChange={(e) => setEditPlaybook({ ...editPlaybook, description: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <Label>Custom Icon (optional)</Label>
                <PlaybookIconUpload value={editPlaybook.icon} onChange={(icon) => setEditPlaybook({ ...editPlaybook, icon })} />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label>Trigger Type</Label>
                  <Select value={editPlaybook.triggerType} onValueChange={(v) => setEditPlaybook({ ...editPlaybook, triggerType: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {triggerTypes.map((t) => (
                        <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label>Priority (1-10)</Label>
                  <NumberInput
                    min={1}
                    max={10}
                    value={editPlaybook.priority}
                    onValueChange={(v) => setEditPlaybook({ ...editPlaybook, priority: v })}
                    fallback={5}
                  />
                </div>
              </div>
              {editPlaybook.triggerType === "scheduled" && (
                <PlaybookScheduleEditor idPrefix="edit-playbook" value={editPlaybook.schedule}
                  onChange={(schedule) => setEditPlaybook({ ...editPlaybook, schedule })} />
              )}
              <div className="flex items-center space-x-4">
                <div className="flex items-center space-x-2">
                  <Switch
                    checked={editPlaybook.isEnabled}
                    onCheckedChange={(v) => setEditPlaybook({ ...editPlaybook, isEnabled: v })}
                  />
                  <Label>Enabled</Label>
                </div>
                <div className="flex items-center space-x-2">
                  <Switch
                    checked={editPlaybook.requiresApproval}
                    onCheckedChange={(v) => setEditPlaybook({ ...editPlaybook, requiresApproval: v })}
                  />
                  <Label>Require Approval</Label>
                </div>
              </div>
              {hasDescendants && (
                <PropagationSwitches kind="playbook" idPrefix="edit-playbook" value={{ appliesToChildren: editPlaybook.appliesToChildren, childMayDisable: editPlaybook.childMayDisable }}
                  onChange={(next) => setEditPlaybook({ ...editPlaybook, ...next })} />
              )}
              <Button
                onClick={() => selectedPlaybook && updateMutation.mutate({ id: selectedPlaybook.id, data: editPlaybook })}
                disabled={!editPlaybook.name || updateMutation.isPending || triggerProblem(editPlaybook.triggerType, editPlaybook.schedule) !== null}
                className="w-full"
              >
                {updateMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Edit className="h-4 w-4 mr-2" />}
                Save Changes
              </Button>
            </div>
          </DialogContent>
        </Dialog>

        {/* ── Automation health strip ──────────────────────────────────────
            Four hollow cards ("52 Total Playbooks") stated numbers and nothing
            else: a 22% success rate carried a GREEN check, reading as healthy
            when it is the single worst number on the page. Each figure now
            carries the one line of context that makes it actionable, and the
            success rate is coloured by its own value. */}
        <div className="mb-6 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-border bg-border lg:grid-cols-4">
          {[
            {
              key: "total",
              icon: Zap,
              value: pbStats?.total ?? "—",
              label: "Playbooks",
              sub: templateCount === undefined ? "counting…" : `${templateCount} from the out-of-box library`,
              tone: "text-primary",
            },
            {
              key: "enabled",
              icon: CheckCircle,
              value: pbStats?.enabled ?? "—",
              label: "Enabled",
              sub: disabledCount === undefined ? "counting…" : disabledCount === 0 ? "all available to trigger" : `${disabledCount} disabled`,
              tone: "text-emerald-500",
            },
            {
              key: "runs",
              icon: Play,
              value: totalExecutions ?? "—",
              label: "Executions",
              sub: neverRunCount === undefined ? "counting…" : neverRunCount > 0 ? `${neverRunCount} playbooks never run` : "every playbook has run",
              tone: "text-violet-400",
            },
            {
              key: "rate",
              icon: successRate >= 80 ? TrendingUp : AlertTriangle,
              value: pbStats === undefined ? "—" : `${successRate}%`,
              label: "Success rate",
              sub: failedExecutions === undefined ? "counting…" : failedExecutions > 0 ? `${failedExecutions} run${failedExecutions === 1 ? "" : "s"} failed or errored` : "no failed runs",
              tone: successRate >= 80 ? "text-emerald-500" : successRate >= 50 ? "text-amber-500" : "text-red-500",
            },
          ].map((m) => (
            <div key={m.key} className="group relative bg-card px-4 py-3.5 transition-colors hover:bg-accent/40">
              <div className="flex items-center gap-2">
                <m.icon className={`h-3.5 w-3.5 ${m.tone}`} />
                <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">{m.label}</span>
              </div>
              <p className={`mt-1 text-2xl font-semibold tabular-nums leading-none ${m.key === "rate" ? m.tone : "text-foreground"}`}>
                {m.value}
              </p>
              <p className="mt-1.5 truncate text-xs text-muted-foreground" title={m.sub}>{m.sub}</p>
            </div>
          ))}
        </div>

        {/* Visual Builder Section */}
        {activeView === "visual" && builderPlaybook && (
          <Card className="mb-6">
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="flex items-center rounded-md border border-border overflow-hidden">
                    <button
                      onClick={() => setActiveView("list")}
                      className="flex items-center gap-1.5 px-3 py-1.5 text-sm text-muted-foreground hover:text-foreground hover:bg-muted transition-colors"
                    >
                      <List className="h-4 w-4" />
                      List View
                    </button>
                    <button
                      className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-blue-700 text-zinc-50"
                    >
                      <LayoutDashboard className="h-4 w-4" />
                      Visual Builder
                    </button>
                  </div>
                  <CardTitle className="text-base text-foreground">
                    {builderPlaybook.name}
                  </CardTitle>
                  <Badge variant="outline" className="text-xs border-border text-muted-foreground">
                    {triggerLabel(builderPlaybook.triggerType)}
                  </Badge>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setActiveView("list");
                    setBuilderPlaybook(null);
                  }}
                  className="text-muted-foreground hover:text-foreground"
                >
                  <X className="h-4 w-4 mr-1" />
                  Close
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <VisualBuilder
                playbook={builderPlaybook}
                steps={builderSteps}
                onStepsChange={setBuilderSteps}
                onSave={() => saveVisualMutation.mutate()}
                isSaving={saveVisualMutation.isPending}
              />
            </CardContent>
          </Card>
        )}

        <Tabs defaultValue="playbooks" className="space-y-4">
          <TabsList>
            <TabsTrigger value="playbooks">Playbooks</TabsTrigger>
            <TabsTrigger value="executions" className="gap-1.5">
              Execution History
              {pendingApprovals.length > 0 && (
                <Badge className="bg-yellow-500 text-yellow-950 hover:bg-yellow-500 h-5 px-1.5 text-xs" title={`${pendingApprovals.length} execution(s) waiting for approval`}>
                  {pendingApprovals.length}
                </Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="templates">Templates</TabsTrigger>
          </TabsList>

          <TabsContent value="playbooks" className="space-y-4">
            {isLoading ? (
              <div className="flex items-center justify-center p-12">
                <Loader2 className="h-8 w-8 animate-spin" />
              </div>
            ) : playbooksError ? (
              <Card>
                <CardContent className="p-12 text-center text-red-500">
                  <p>Failed to load playbooks. Please refresh the page.</p>
                </CardContent>
              </Card>
            ) : playbooksTotal === 0 && !playbookFiltersActive ? (
              <Card>
                <CardContent className="p-12 text-center">
                  <Zap className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                  <h3 className="text-lg font-medium mb-2">No Playbooks Yet</h3>
                  <p className="text-muted-foreground mb-4">Create your first automated response playbook to get started</p>
                  <Button onClick={() => setIsCreateOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    Create Playbook
                  </Button>
                </CardContent>
              </Card>
            ) : (
              <>
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
                  <div className="relative flex-1">
                    <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                    <Input
                      className="pl-9"
                      placeholder="Search playbooks by name, description, or category…"
                      value={playbookSearch}
                      onChange={(e) => setPlaybookSearch(e.target.value)}
                      data-testid="playbook-search"
                    />
                  </div>
                  <Select value={playbookCategoryFilter} onValueChange={setPlaybookCategoryFilter}>
                    <SelectTrigger className="sm:w-56"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All categories</SelectItem>
                      {categoryOptions.map((cat) => (
                        <SelectItem key={cat} value={cat}>{categoryLabel(cat)}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Select value={playbookStatusFilter} onValueChange={setPlaybookStatusFilter}>
                    <SelectTrigger className="sm:w-40"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All states</SelectItem>
                      <SelectItem value="enabled">Enabled</SelectItem>
                      <SelectItem value="disabled">Disabled</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {/* The count line used to sit alone under the filters. Pairing
                    it with the density control gives the row a job and keeps the
                    control next to the list it reflows. */}
                <div className="flex items-center justify-between gap-3">
                  <p className="text-sm text-muted-foreground" data-testid="playbook-visible-count">
                    Showing {visiblePlaybooks.length} of {playbooksTotal} playbook{playbooksTotal === 1 ? "" : "s"}
                  </p>
                  <div className="flex items-center rounded-lg border border-border p-0.5" role="group" aria-label="Row density">
                    {([["comfortable", Rows3, "Comfortable"], ["compact", AlignJustify, "Compact"]] as const).map(([mode, Icon, label]) => (
                      <button
                        key={mode}
                        type="button"
                        onClick={() => setDensity(mode)}
                        aria-pressed={density === mode}
                        title={`${label} rows`}
                        data-testid={`density-${mode}`}
                        className={`flex h-7 w-8 items-center justify-center rounded-md transition-colors ${
                          density === mode
                            ? "bg-primary/15 text-primary"
                            : "text-muted-foreground hover:bg-accent hover:text-foreground"
                        }`}
                      >
                        <Icon className="h-3.5 w-3.5" />
                        <span className="sr-only">{label}</span>
                      </button>
                    ))}
                  </div>
                </div>

                {visiblePlaybooks.length === 0 ? (
                  <Card>
                    <CardContent className="p-12 text-center">
                      <Search className="h-10 w-10 mx-auto text-muted-foreground mb-4" />
                      <h3 className="text-lg font-medium mb-2">No playbooks match these filters</h3>
                      <p className="text-muted-foreground mb-4">
                        {pbStats?.total ?? 0} playbook{(pbStats?.total ?? 0) === 1 ? " exists" : "s exist"} — clear the search or filters to see them.
                      </p>
                      <Button
                        variant="outline"
                        onClick={() => { setPlaybookSearch(""); setPlaybookCategoryFilter("all"); setPlaybookStatusFilter("all"); }}
                      >
                        Clear filters
                      </Button>
                    </CardContent>
                  </Card>
                ) : (
              /* ── Playbook rows ────────────────────────────────────────────
                  The old card spent ~220px of height per playbook on three
                  lines of content, so the 52 shipped playbooks were a ~12,000px
                  scroll, and every row carried EIGHT competing controls — a
                  switch, three labelled buttons and four unlabelled icons, with
                  an unlabelled destructive delete sitting next to edit. These
                  rows lead with the one thing being scanned for (name, health,
                  when it last ran), keep Run as the single primary action, and
                  put everything else behind one menu. Compact mode drops the
                  description for a pure index. */
              <div className="overflow-hidden rounded-xl border border-border">
                {visiblePlaybooks.map((playbook) => {
                  const runs = playbook.executionCount || 0;
                  const ok = playbook.successCount || 0;
                  const bad = playbook.failureCount || 0;
                  const pct = runs > 0 ? Math.round((ok / runs) * 100) : null;
                  const lastAt = playbook.lastExecutedAt && !isNaN(new Date(playbook.lastExecutedAt).getTime())
                    ? new Date(playbook.lastExecutedAt) : null;
                  // A status rail carries the state a switch alone cannot: never
                  // run is not the same as healthy, and a playbook whose runs
                  // mostly fail should not look like one that has never failed.
                  const rail = !playbook.isEnabled ? "bg-muted-foreground/30"
                    : runs === 0 ? "bg-muted-foreground/40"
                    : pct !== null && pct >= 80 ? "bg-emerald-500"
                    : pct !== null && pct >= 50 ? "bg-amber-500"
                    : "bg-red-500";
                  return (
                    <div
                      key={playbook.id}
                      data-testid="playbook-row"
                      className={`group relative flex items-center gap-4 border-b border-border bg-card px-4 transition-colors last:border-b-0 hover:bg-accent/40 ${
                        density === "compact" ? "py-2.5" : "py-3.5"
                      } ${playbook.isEnabled ? "" : "opacity-60"}`}
                    >
                      <span className={`absolute inset-y-0 left-0 w-[3px] ${rail}`} aria-hidden="true" />

                      {playbook.icon ? (
                        <img src={playbook.icon} alt="" className="h-8 w-8 shrink-0 rounded-md object-contain" />
                      ) : (
                        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-primary/10 text-primary">
                          <Zap className="h-4 w-4" />
                        </div>
                      )}

                      <div className="min-w-0 flex-1">
                        {/* Compact mode must keep a CONSTANT row height — an
                            approval chip wrapping to a second line broke the
                            scan rhythm exactly where density was the point. */}
                        <div className={`flex items-center gap-x-2 gap-y-1 ${density === "compact" ? "flex-nowrap overflow-hidden" : "flex-wrap"}`}>
                          <h3 className="truncate text-sm font-semibold text-foreground">{playbook.name}</h3>
                          <Badge className={`${getCategoryColor(playbook.category)} whitespace-nowrap px-1.5 py-0 text-[10px] font-medium`}>
                            {categoryLabel(playbook.category)}
                          </Badge>
                          <span className="whitespace-nowrap text-[11px] text-muted-foreground">
                            {triggerLabel(playbook.triggerType)}
                          </span>
                          {playbook.triggerType === "scheduled" && (() => {
                            const c = (playbook.triggerConditions ?? {}) as { schedule?: string; timezone?: string };
                            const missing = triggerProblem("scheduled", c) !== null;
                            return (
                              <span data-testid={`playbook-schedule-${playbook.id}`} title={missing ? "This playbook will not run until it is given a schedule: edit it and choose one." : c.schedule}
                                className={`whitespace-nowrap text-[11px] ${missing ? "font-medium text-destructive" : "text-muted-foreground"}`}>
                                {missing ? "No schedule — will not run" : describeSchedule(c.schedule, c.timezone)}
                              </span>
                            );
                          })()}
                          {playbook.requiresApproval && (
                            <span
                              className="inline-flex items-center gap-1 whitespace-nowrap rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] font-medium text-amber-600 dark:text-amber-400"
                              title="Runs are held for human approval before any step executes"
                            >
                              <Shield className="h-2.5 w-2.5" /> Approval
                            </span>
                          )}
                          {playbook.inherited && <InheritedBadge id={playbook.id} from={playbook.inheritedFrom} optedOut={playbook.optedOut} kind="playbook" />}
                          {!playbook.inherited && playbook.appliesToChildren && <PropagatedBadge id={playbook.id} reaches={playbook.inheritedBy} optOutCount={playbook.optOutCount} childMayDisable={playbook.childMayDisable} />}
                        </div>
                        {density === "comfortable" && playbook.description && (
                          <p className="mt-0.5 truncate text-xs text-muted-foreground" title={playbook.description}>
                            {playbook.description}
                          </p>
                        )}
                      </div>

                      {/* Run health — a proportional bar beats three separate
                          counts a reader has to divide in their head. */}
                      <div className="hidden w-40 shrink-0 lg:block">
                        {runs === 0 ? (
                          <span className="text-xs text-muted-foreground">Never run</span>
                        ) : (
                          <div title={`${ok} succeeded, ${bad} failed, of ${runs} runs`}>
                            <div className="flex items-baseline justify-between text-xs">
                              <span className="tabular-nums text-muted-foreground">{runs} run{runs === 1 ? "" : "s"}</span>
                              <span className={`tabular-nums font-medium ${
                                pct! >= 80 ? "text-emerald-500" : pct! >= 50 ? "text-amber-500" : "text-red-500"
                              }`}>{pct}%</span>
                            </div>
                            <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-muted">
                              <div
                                className={`h-full rounded-full ${pct! >= 80 ? "bg-emerald-500" : pct! >= 50 ? "bg-amber-500" : "bg-red-500"}`}
                                style={{ width: `${Math.max(pct!, 2)}%` }}
                              />
                            </div>
                          </div>
                        )}
                      </div>

                      <div className="hidden w-28 shrink-0 text-right text-xs text-muted-foreground xl:block">
                        {lastAt ? (
                          <span title={formatDateTime(lastAt)}>{relativeTime(lastAt)}</span>
                        ) : (
                          <span className="opacity-60">—</span>
                        )}
                      </div>

                      {playbook.inherited ? (
                        // Read-only here: the parent edits it, once, for every tenant it reaches. A run from here lands in THIS tenant.
                        <div className="flex shrink-0 items-center gap-1.5" data-testid={`row-readonly-${playbook.id}`}>
                          <span className="text-xs text-muted-foreground">Read-only</span>
                          {playbook.childMayDisable && (
                            <OptOutButton id={playbook.id} optedOut={playbook.optedOut === true} pending={optOutMutation.isPending} onToggle={(optOut) => optOutMutation.mutate({ id: playbook.id, optOut })} />
                          )}
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => executeMutation.mutate(playbook.id)}
                            disabled={playbook.optedOut === true || (executeMutation.isPending && executeMutation.variables === playbook.id)}
                            title={playbook.optedOut ? "Opted out: this playbook no longer applies here" : "Run this inherited playbook now, in your tenant, with your tenant's connectors"}
                            className="h-8 border-primary/40 text-primary hover:bg-primary hover:text-primary-foreground"
                            data-testid={`btn-run-inherited-${playbook.id}`}
                          >
                            <Play className="mr-1 h-3.5 w-3.5" />
                            Run
                          </Button>
                        </div>
                      ) : (
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Switch
                          checked={playbook.isEnabled}
                          onCheckedChange={(v) => toggleMutation.mutate({ id: playbook.id, isEnabled: v })}
                          aria-label={`${playbook.isEnabled ? "Disable" : "Enable"} ${playbook.name}`}
                        />
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => executeMutation.mutate(playbook.id)}
                          disabled={!playbook.isEnabled || (executeMutation.isPending && executeMutation.variables === playbook.id)}
                          title={!playbook.isEnabled ? "Enable the playbook to run it" : "Run playbook now"}
                          className="h-8 border-primary/40 text-primary hover:bg-primary hover:text-primary-foreground"
                        >
                          <Play className="mr-1 h-3.5 w-3.5" />
                          Run
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => openVisualBuilder(playbook)}
                          className="h-8 text-muted-foreground hover:text-foreground"
                          title="Open the visual step builder"
                        >
                          <LayoutDashboard className="h-3.5 w-3.5" />
                          <span className="ml-1 hidden 2xl:inline">Builder</span>
                        </Button>
                        <AiRefinePlaybookDialog playbook={playbook} />
                        <PlaybookHistoryDialog playbook={playbook} />
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button variant="ghost" size="sm" className="h-8 w-8 p-0" aria-label={`More actions for ${playbook.name}`}>
                              <MoreHorizontal className="h-4 w-4" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end" className="w-56">
                            <DropdownMenuItem
                              disabled={dryRunMutation.isPending}
                              onSelect={() => {
                                const offenseId = window.prompt(
                                  "Dry-run against an offense (optional). Enter an offense UUID to template the steps with its data, or leave blank to dry-run without context:"
                                );
                                if (offenseId === null) return;
                                dryRunMutation.mutate({ playbookId: playbook.id, offenseId: offenseId.trim() || undefined });
                              }}
                            >
                              <TestTube className="mr-2 h-4 w-4" />
                              Dry run (no side effects)
                            </DropdownMenuItem>
                            <DropdownMenuItem
                              onSelect={() => {
                                setEditPlaybook({
                                  name: playbook.name,
                                  description: playbook.description || "",
                                  category: playbook.category,
                                  triggerType: playbook.triggerType,
                                  isEnabled: playbook.isEnabled,
                                  requiresApproval: playbook.requiresApproval || false,
                                  priority: playbook.priority || 5,
                                  icon: playbook.icon ?? null,
                                  appliesToChildren: playbook.appliesToChildren === true,
                                  childMayDisable: playbook.childMayDisable === true,
                                  triggerConditions: playbook.triggerConditions,
                                  schedule: scheduleOf(playbook.triggerConditions),
                                });
                                setSelectedPlaybook(playbook);
                                setIsEditOpen(true);
                              }}
                            >
                              <Edit className="mr-2 h-4 w-4" />
                              Edit details
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem
                              className="text-red-600 focus:text-red-600"
                              onSelect={() => {
                                if (confirm(`Delete playbook "${playbook.name}"? This cannot be undone.`)) {
                                  deleteMutation.mutate(playbook.id);
                                }
                              }}
                            >
                              <Trash2 className="mr-2 h-4 w-4" />
                              Delete playbook
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </div>
                      )}
                    </div>
                  );
                })}
              </div>
                )}
                {hasNextPage && (
                  <div className="flex justify-center">
                    <Button variant="outline" size="sm" onClick={() => void fetchNextPage()} disabled={isFetchingNextPage} data-testid="button-load-more-playbooks">
                      {isFetchingNextPage ? "Loading…" : `Load more (${visiblePlaybooks.length} of ${playbooksTotal})`}
                    </Button>
                  </div>
                )}
              </>
            )}
          </TabsContent>

          <TabsContent value="executions" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle>Recent Executions</CardTitle>
                <CardDescription>Track the status and results of playbook runs</CardDescription>
              </CardHeader>
              <CardContent>
                {executionsError ? (
                  <div className="text-center py-8 text-red-500">
                    Couldn't load execution history — this is a load error, not an empty history. Please retry.
                  </div>
                ) : recentExecutions.length === 0 ? (
                  <div className="text-center py-8 text-muted-foreground">
                    No executions yet. Run a playbook to see execution history.
                  </div>
                ) : (
                  /* A run's shape — how far it got, and how much of it worked —
                     is the question this tab exists to answer, and the old rows
                     answered it with the bare text "6/7 steps". Each run now
                     carries a step-progress bar tinted by outcome, on a timeline
                     rail, so a column of runs can be read at a glance. */
                  <div className="relative space-y-2 before:absolute before:left-[13px] before:top-2 before:bottom-2 before:w-px before:bg-border">
                    {recentExecutions.map((execution) => {
                      const playbook = playbooks.find((p) => p.id === execution.playbookId);
                      const total = execution.totalSteps || 0;
                      const done = execution.stepsCompleted || 0;
                      const progress = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
                      const tone = execution.status === "completed" ? "bg-emerald-500"
                        : execution.status === "completed_with_errors" ? "bg-amber-500"
                        : execution.status === "failed" ? "bg-red-500"
                        : execution.status === "running" ? "bg-primary"
                        : "bg-muted-foreground/50";
                      const started = execution.startedAt && !isNaN(new Date(execution.startedAt).getTime())
                        ? new Date(execution.startedAt) : null;
                      return (
                        <div key={execution.id} data-testid="execution-row" className="relative flex items-center justify-between gap-4 rounded-lg border border-border bg-card p-3 pl-10 transition-colors hover:bg-accent/40">
                          <span className="absolute left-[6px] top-1/2 z-10 -translate-y-1/2 rounded-full bg-card p-0.5">
                            {execution.status === "completed" && <CheckCircle className="h-4 w-4 text-emerald-500" />}
                            {execution.status === "completed_with_errors" && <AlertTriangle className="h-4 w-4 text-amber-500" />}
                            {execution.status === "running" && <Loader2 className="h-4 w-4 animate-spin text-primary" />}
                            {execution.status === "failed" && <XCircle className="h-4 w-4 text-red-500" />}
                            {execution.status === "waiting_approval" && <Clock className="h-4 w-4 text-amber-500" />}
                          </span>
                          <div className="min-w-0 flex-1">
                            <p className="truncate text-sm font-medium">
                              <RouterLink href={`/response/runs/${execution.id}`} className="hover:underline" data-testid={`link-execution-run-${execution.id}`}>{execution.playbookName || playbook?.name || "Unknown Playbook"}</RouterLink>
                            </p>
                            <p className="truncate text-xs text-muted-foreground">
                              {execution.triggerSource} trigger
                              {started && <> · <span title={formatDateTime(started)}>{relativeTime(started)}</span></>}
                              {typeof execution.duration === "number" && execution.duration > 0 && <> · {Math.round(execution.duration / 1000)}s</>}
                            </p>
                            {total > 0 && (
                              <div className="mt-1.5 flex items-center gap-2">
                                <div className="h-1 w-32 overflow-hidden rounded-full bg-muted">
                                  <div className={`h-full rounded-full ${tone}`} style={{ width: `${Math.max(progress, 2)}%` }} />
                                </div>
                                <span className="text-[11px] tabular-nums text-muted-foreground">{done}/{total} steps</span>
                              </div>
                            )}
                          </div>
                          <div className="flex shrink-0 items-center gap-3">
                            {["completed", "completed_with_errors", "failed"].includes(execution.status) && (
                              <>
                                <ExecutionSummaryButton executionId={execution.id} />
                                <AiStepReviewButton executionId={execution.id} />
                              </>
                            )}
                            {execution.status === "waiting_approval" && (
                              <div className="flex items-center gap-2">
                                <Button
                                  size="sm"
                                  className="bg-green-600 hover:bg-green-700 text-zinc-50"
                                  disabled={approvalMutation.isPending && approvalMutation.variables?.id === execution.id}
                                  onClick={() => approvalMutation.mutate({ id: execution.id, status: "approved" })}
                                  title="Approve and run — a different analyst than the requester must approve"
                                >
                                  <CheckCircle className="h-4 w-4 mr-1" />
                                  Approve
                                </Button>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  className="border-red-500 text-red-600 hover:bg-red-950/30"
                                  disabled={approvalMutation.isPending && approvalMutation.variables?.id === execution.id}
                                  onClick={() => approvalMutation.mutate({ id: execution.id, status: "rejected" })}
                                  title="Reject — the queued run will not execute"
                                >
                                  <XCircle className="h-4 w-4 mr-1" />
                                  Reject
                                </Button>
                              </div>
                            )}
                            <Badge className={`${getStatusColor(execution.status)} whitespace-nowrap`}>
                              {execution.status.replace(/_/g, " ")}
                            </Badge>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* The template library is the tenant's own template-flagged playbooks.
              It used to be a hardcoded list of six names that existed nowhere in
              the database, so "Use Template" produced an empty playbook whose
              steps had to be authored from scratch. */}
          <TabsContent value="templates" className="space-y-4">
            {templatePlaybooks.length === 0 ? (
              <Card>
                <CardContent className="p-12 text-center">
                  <Copy className="h-10 w-10 mx-auto text-muted-foreground mb-4" />
                  <h3 className="text-lg font-medium mb-2">No Templates</h3>
                  <p className="text-muted-foreground">
                    Mark a playbook as a template to reuse its shape as the starting point for new playbooks.
                  </p>
                </CardContent>
              </Card>
            ) : (
              <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
                {templatePlaybooks.map((template) => (
                  <Card key={template.id} className="flex flex-col hover:shadow-md transition-shadow">
                    <CardContent className="p-6 flex flex-col flex-1">
                      <Badge className={getCategoryColor(template.category)} variant="outline">
                        {categoryLabel(template.category)}
                      </Badge>
                      <h3 className="font-semibold mt-3 mb-2">{template.name}</h3>
                      <p className="text-sm text-muted-foreground mb-4 flex-1">{template.description}</p>
                      <Button
                        variant="outline"
                        size="sm"
                        className="w-full"
                        onClick={() => {
                          setNewPlaybook({
                            name: `${template.name} (copy)`,
                            description: template.description || "",
                            category: template.category,
                            triggerType: template.triggerType || "manual",
                            isEnabled: false,
                            requiresApproval: template.requiresApproval || false,
                            priority: template.priority || 5,
                            tags: [],
                            icon: (template as any).icon ?? null,
                            triggerConditions: template.triggerConditions,
                            schedule: scheduleOf(template.triggerConditions),
                          });
                          setIsCreateOpen(true);
                        }}
                      >
                        <Copy className="h-4 w-4 mr-2" />
                        Use Template
                      </Button>
                    </CardContent>
                  </Card>
                ))}
              </div>
            )}
          </TabsContent>
        </Tabs>
      </PageContainer>

      {/* Dry-run result viewer — shows the resolved step plan from POST
          /api/soar/playbooks/:id/test so content devs can verify what
          their playbook would actually do against a real offense. */}
      <Dialog open={dryRunOpen} onOpenChange={setDryRunOpen}>
        <DialogContent className="max-w-3xl">
          <DialogHeader>
            <DialogTitle>
              Dry-run plan — {dryRunResult?.playbookName ?? ""}
            </DialogTitle>
          </DialogHeader>
          {dryRunResult && (
            <div className="space-y-3 text-sm">
              <div className="text-xs text-muted-foreground">
                {dryRunResult.notes}
              </div>
              {dryRunResult.contextResolved && (
                <div className="rounded border bg-muted/50 p-2 text-xs font-mono">
                  context: {JSON.stringify(dryRunResult.contextResolved, null, 2)}
                </div>
              )}
              <div className="space-y-2">
                {(dryRunResult.plan ?? []).map((step: any) => (
                  <div key={step.stepId} className="rounded border p-3 space-y-1">
                    <div className="flex items-center justify-between">
                      <div className="font-medium">
                        [{step.stepNumber}] {step.name}
                      </div>
                      <Badge variant="outline" className="font-mono text-xs">
                        {step.actionType}
                      </Badge>
                    </div>
                    <pre className="text-xs bg-muted rounded p-2 overflow-x-auto">
{JSON.stringify(step.resolvedConfig, null, 2)}
                    </pre>
                    {step.unresolvedTemplates?.length > 0 && (
                      <div className="text-xs text-orange-500">
                        ⚠ unresolved templates: {step.unresolvedTemplates.join(", ")}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
    </RoleGuard>
  );
}
