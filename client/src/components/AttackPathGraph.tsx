import { useCallback, useEffect, useMemo } from 'react';
import {
  ReactFlow,
  Node,
  Edge,
  Background,
  Controls,
  MiniMap,
  useNodesState,
  useEdgesState,
  MarkerType,
  Handle,
  Position,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Badge } from '@/components/ui/badge';
import { Server, User, Globe, Key, FileCode, Database, AlertTriangle } from 'lucide-react';

interface AttackPathNode {
  id: string;
  nodeType: string;
  nodeLabel: string;
  ipAddress: string;
  hostname: string;
  username: string;
  isCompromised: boolean;
  riskScore: number;
  mitreTechniques: string[];
  positionX: number;
  positionY: number;
}

interface AttackPathEdge {
  id: string;
  sourceNodeId: string;
  targetNodeId: string;
  edgeType: string;
  edgeLabel: string;
  technique: string;
  tactic: string;
  confidence: number;
}

interface AttackPathGraphProps {
  nodes: AttackPathNode[];
  edges: AttackPathEdge[];
  onNodeClick?: (node: AttackPathNode) => void;
}

const nodeTypeIcons: Record<string, any> = {
  host: Server,
  user: User,
  network: Globe,
  credential: Key,
  file: FileCode,
  service: Database,
  process: FileCode,
};

function CustomNode({ data }: { data: AttackPathNode & { selected?: boolean } }) {
  const Icon = nodeTypeIcons[data.nodeType] || Server;
  
  return (
    <div
      className={`px-4 py-3 rounded-lg border-2 shadow-lg transition-all duration-200 min-w-[140px] ${
        data.isCompromised
          ? 'bg-red-50 dark:bg-red-900/30 border-red-500 shadow-red-200 dark:shadow-red-900/50'
          : 'bg-white dark:bg-gray-800 border-gray-300 dark:border-gray-600'
      } ${data.selected ? 'ring-2 ring-blue-500 ring-offset-2' : ''}`}
    >
      <Handle type="target" position={Position.Left} className="!bg-blue-500 !w-3 !h-3" />
      
      <div className="flex items-center gap-2 mb-2">
        <div className={`p-1.5 rounded-md ${data.isCompromised ? 'bg-red-100 dark:bg-red-800' : 'bg-blue-100 dark:bg-blue-900'}`}>
          <Icon className={`h-4 w-4 ${data.isCompromised ? 'text-red-600 dark:text-red-400' : 'text-blue-600 dark:text-blue-400'}`} />
        </div>
        <span className="font-semibold text-sm dark:text-white">{data.nodeLabel}</span>
        {data.isCompromised && (
          <AlertTriangle className="h-4 w-4 text-red-500 animate-pulse" />
        )}
      </div>
      
      {data.ipAddress && (
        <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">IP: {data.ipAddress}</p>
      )}
      {data.hostname && (
        <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">Host: {data.hostname}</p>
      )}
      {data.username && (
        <p className="text-xs text-gray-500 dark:text-gray-400 mb-1">User: {data.username}</p>
      )}
      
      {data.riskScore > 0 && (
        <Badge 
          variant="outline" 
          className={`text-xs mt-1 ${
            data.riskScore > 70 
              ? 'bg-red-100 text-red-700 border-red-300 dark:bg-red-900/50 dark:text-red-300' 
              : data.riskScore > 40 
                ? 'bg-yellow-100 text-yellow-700 border-yellow-300 dark:bg-yellow-900/50 dark:text-yellow-300' 
                : 'bg-green-100 text-green-700 border-green-300 dark:bg-green-900/50 dark:text-green-300'
          }`}
        >
          Risk: {data.riskScore}%
        </Badge>
      )}
      
      {data.mitreTechniques && data.mitreTechniques.length > 0 && (
        <div className="flex flex-wrap gap-1 mt-2">
          {data.mitreTechniques.slice(0, 2).map((technique, idx) => (
            <Badge key={idx} variant="secondary" className="text-xs">
              {technique}
            </Badge>
          ))}
          {data.mitreTechniques.length > 2 && (
            <Badge variant="secondary" className="text-xs">
              +{data.mitreTechniques.length - 2}
            </Badge>
          )}
        </div>
      )}
      
      <Handle type="source" position={Position.Right} className="!bg-blue-500 !w-3 !h-3" />
    </div>
  );
}

const nodeTypes = {
  custom: CustomNode,
};

// Bound what ReactFlow renders. A noisy tenant's attack path can carry hundreds of
// nodes and up to the engine's ~500-event edge count; ReactFlow lays out and
// measures every node synchronously and re-renders every ANIMATED edge each frame,
// plus the MiniMap redraws on each viewport change — so an uncapped path locked the
// tab on open. Cap node/edge volume, and disable per-edge animation once the graph
// is large enough that animating it would jank.
const MAX_GRAPH_NODES = 150;
const MAX_GRAPH_EDGES = 300;
const MAX_ANIMATED_EDGES = 60;

export default function AttackPathGraph({ nodes: pathNodes, edges: pathEdges, onNodeClick }: AttackPathGraphProps) {
  const { cappedNodes, cappedEdges, truncated } = useMemo(() => {
    const cNodes = pathNodes.slice(0, MAX_GRAPH_NODES);
    const keep = new Set(cNodes.map((n) => n.id));
    // Only keep edges whose BOTH endpoints survived the node cap (a dangling edge
    // renders nothing useful and still costs layout), then cap the edge count.
    const cEdges = pathEdges
      .filter((e) => keep.has(e.sourceNodeId) && keep.has(e.targetNodeId))
      .slice(0, MAX_GRAPH_EDGES);
    return {
      cappedNodes: cNodes,
      cappedEdges: cEdges,
      truncated: pathNodes.length > cNodes.length || pathEdges.length > cEdges.length,
    };
  }, [pathNodes, pathEdges]);
  const animateEdges = cappedEdges.length <= MAX_ANIMATED_EDGES;

  const flowNodes: Node[] = useMemo(() =>
    cappedNodes.map((node, idx) => ({
      id: node.id,
      type: 'custom',
      // B42-P3-05: nullish, not ||. A stored coordinate of 0 is a VALID
      // position (top/left edge); `||` treated it as absent and flung the node
      // to the fallback layout.
      position: {
        x: node.positionX ?? idx * 250 + 50,
        y: node.positionY ?? Math.sin(idx * 0.5) * 100 + 150
      },
      data: { ...node },
    })),
    [cappedNodes]
  );

  const flowEdges: Edge[] = useMemo(() =>
    cappedEdges.map((edge) => {
      // The DB stores confidence as a 0-1 float; normalise to 0-100 for
      // threshold comparisons so the colour/animation logic is readable.
      const confidencePct = (edge.confidence ?? 0) * 100;
      return {
        id: edge.id,
        source: edge.sourceNodeId,
        target: edge.targetNodeId,
        label: edge.edgeLabel || edge.technique,
        type: 'smoothstep',
        animated: animateEdges && confidencePct > 70,
        style: {
          stroke: confidencePct > 70 ? '#ef4444' : confidencePct > 40 ? '#f59e0b' : '#3b82f6',
          strokeWidth: 2,
        },
        labelStyle: {
          fill: '#6b7280',
          fontWeight: 500,
          fontSize: 11,
        },
        labelBgStyle: {
          fill: 'white',
          fillOpacity: 0.9,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: confidencePct > 70 ? '#ef4444' : confidencePct > 40 ? '#f59e0b' : '#3b82f6',
        },
      };
    }),
    [pathEdges]
  );

  const [nodes, setNodes, onNodesChange] = useNodesState(flowNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(flowEdges);

  // Sync ReactFlow internal state when the parent passes new nodes/edges props.
  // useNodesState/useEdgesState only read the initializer once, so without this
  // effect the graph stays permanently stale after the first render.
  useEffect(() => {
    setNodes(flowNodes);
  }, [flowNodes, setNodes]);

  useEffect(() => {
    setEdges(flowEdges);
  }, [flowEdges, setEdges]);

  const handleNodeClick = useCallback((_: any, node: Node) => {
    if (onNodeClick) {
      const pathNode = pathNodes.find(n => n.id === node.id);
      if (pathNode) {
        onNodeClick(pathNode);
      }
    }
  }, [onNodeClick, pathNodes]);

  if (pathNodes.length === 0) {
    return (
      <div className="h-[500px] flex items-center justify-center bg-gray-50 dark:bg-gray-800 rounded-lg border border-dashed border-gray-300 dark:border-gray-600">
        <div className="text-center text-gray-500 dark:text-gray-400">
          <Server className="h-12 w-12 mx-auto mb-3 opacity-50" />
          <p className="font-medium">No attack path data</p>
          <p className="text-sm">Select an attack path to visualize</p>
        </div>
      </div>
    );
  }

  return (
    <div className="relative h-[500px] rounded-lg overflow-hidden border border-gray-200 dark:border-gray-700">
      {truncated && (
        <div className="absolute top-2 left-2 z-10 rounded bg-amber-500/90 px-2 py-1 text-xs font-medium text-white shadow">
          Showing {cappedNodes.length} of {pathNodes.length} nodes · {cappedEdges.length} of {pathEdges.length} edges (capped for performance)
        </div>
      )}
      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={handleNodeClick}
        nodeTypes={nodeTypes}
        fitView
        attributionPosition="bottom-left"
        className="bg-gray-50 dark:bg-gray-900"
      >
        <Background color="#94a3b8" gap={20} size={1} />
        <Controls className="!bg-white dark:!bg-gray-800 !border-gray-200 dark:!border-gray-700 !shadow-lg" />
        <MiniMap 
          nodeColor={(node) => {
            const data = node.data as unknown as AttackPathNode;
            return data?.isCompromised ? '#ef4444' : '#3b82f6';
          }}
          className="!bg-white dark:!bg-gray-800 !border-gray-200 dark:!border-gray-700"
        />
      </ReactFlow>
    </div>
  );
}
