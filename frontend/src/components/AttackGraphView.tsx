import { useMemo, useState } from 'react'
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react'
import {
  AlertTriangle,
  Cpu,
  FileCode2,
  Globe,
  Server,
  User,
  X,
} from 'lucide-react'
import type { BackendGraphEdge, BackendGraphNode, GraphNodeType, GraphResponse } from '../types'

const NODE_META: Record<
  GraphNodeType,
  { border: string; bg: string; badge: string; text: string; mini: string; col: number }
> = {
  Network: {
    border: 'border-sky-500/70',
    bg: 'bg-sky-950/75',
    badge: 'bg-sky-500/20 text-sky-300',
    text: 'text-sky-200',
    mini: '#38bdf8',
    col: 0,
  },
  User: {
    border: 'border-cyan-500/70',
    bg: 'bg-cyan-950/75',
    badge: 'bg-cyan-500/20 text-cyan-300',
    text: 'text-cyan-200',
    mini: '#22d3ee',
    col: 1,
  },
  Host: {
    border: 'border-indigo-500/70',
    bg: 'bg-indigo-950/80',
    badge: 'bg-indigo-500/20 text-indigo-300',
    text: 'text-indigo-200',
    mini: '#818cf8',
    col: 2,
  },
  Process: {
    border: 'border-violet-500/70',
    bg: 'bg-violet-950/80',
    badge: 'bg-violet-500/20 text-violet-300',
    text: 'text-violet-200',
    mini: '#a78bfa',
    col: 3,
  },
  File: {
    border: 'border-emerald-500/70',
    bg: 'bg-emerald-950/75',
    badge: 'bg-emerald-500/20 text-emerald-300',
    text: 'text-emerald-200',
    mini: '#34d399',
    col: 4,
  },
  GAP_EVENT: {
    border: 'border-amber-400 border-dashed',
    bg: 'bg-amber-950/80',
    badge: 'bg-amber-500/25 text-amber-200',
    text: 'text-amber-100',
    mini: '#fbbf24',
    col: 2,
  },
}

const EDGE_COLOR: Record<string, string> = {
  FAILED_LOGIN: '#f43f5e',
  AUTHENTICATED_AS: '#38bdf8',
  SPAWNED: '#a78bfa',
  HOSTED_PROCESS: '#64748b',
  WROTE_FILE: '#34d399',
  EXECUTED_ARTIFACT: '#f59e0b',
  CONNECTED_OUTBOUND: '#fb7185',
  LOG_GAP_AT: '#fbbf24',
}

function NodeIcon({ type }: { type: GraphNodeType }) {
  const cls = 'h-4 w-4 shrink-0'
  switch (type) {
    case 'Host':
      return <Server className={cls} />
    case 'User':
      return <User className={cls} />
    case 'Process':
      return <Cpu className={cls} />
    case 'File':
      return <FileCode2 className={cls} />
    case 'Network':
      return <Globe className={cls} />
    case 'GAP_EVENT':
      return <AlertTriangle className={`${cls} text-amber-300`} />
  }
}

interface CyberNodeData extends Record<string, unknown> {
  backend: BackendGraphNode
}

function CyberNode({ data, selected }: NodeProps<Node<CyberNodeData>>) {
  const node = data.backend
  const meta = NODE_META[node.type] ?? NODE_META.Host

  return (
    <div
      className={`min-w-[185px] max-w-[240px] rounded-xl border-2 px-3.5 py-2.5 shadow-lg backdrop-blur-sm transition ${meta.border} ${meta.bg} ${
        selected ? 'ring-2 ring-white/80' : ''
      }`}
    >
      <Handle type="target" position={Position.Left} className="!h-2.5 !w-2.5 !bg-slate-400" />
      <div className="flex items-center justify-between gap-2">
        <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${meta.badge}`}>
          <NodeIcon type={node.type} />
          {node.type}
        </span>
      </div>
      <div className={`mt-1.5 truncate text-xs font-semibold ${meta.text}`} title={node.label}>
        {node.label}
      </div>
      <div className="mt-0.5 truncate font-mono text-[10px] text-slate-400" title={node.id}>
        {node.id}
      </div>
      <Handle type="source" position={Position.Right} className="!h-2.5 !w-2.5 !bg-slate-400" />
    </div>
  )
}

const nodeTypes = { cyber: CyberNode }

interface AttackGraphViewProps {
  graph: GraphResponse | null
}

export default function AttackGraphView({ graph }: AttackGraphViewProps) {
  const [selectedNode, setSelectedNode] = useState<BackendGraphNode | null>(null)
  const [selectedEdge, setSelectedEdge] = useState<BackendGraphEdge | null>(null)

  const { flowNodes, flowEdges } = useMemo(() => {
    if (!graph) return { flowNodes: [] as Node<CyberNodeData>[], flowEdges: [] as Edge[] }

    // Deterministic layered column layout by node type.
    const colCounts: Record<number, number> = {}
    const regularNodes = graph.nodes.filter((n) => n.type !== 'GAP_EVENT')
    const gapNodes = graph.nodes.filter((n) => n.type === 'GAP_EVENT')

    const placed: Node<CyberNodeData>[] = regularNodes.map((n) => {
      const col = NODE_META[n.type]?.col ?? 2
      const row = colCounts[col] ?? 0
      colCounts[col] = row + 1
      return {
        id: n.id,
        type: 'cyber',
        position: { x: col * 290 + 40, y: row * 145 + 170 },
        data: { backend: n },
      }
    })

    gapNodes.forEach((n, idx) => {
      placed.push({
        id: n.id,
        type: 'cyber',
        position: { x: idx * 290 + 180, y: 20 },
        data: { backend: n },
      })
    })

    const edges: Edge[] = graph.edges.map((e) => {
      const stroke = EDGE_COLOR[e.relation] ?? '#94a3b8'
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.relation,
        animated: e.relation === 'EXECUTED_ARTIFACT' || e.relation === 'CONNECTED_OUTBOUND' || e.relation === 'LOG_GAP_AT',
        style: {
          stroke,
          strokeWidth: e.relation === 'LOG_GAP_AT' ? 2 : 1.75,
          strokeDasharray: e.relation === 'LOG_GAP_AT' ? '6 4' : undefined,
        },
        labelStyle: { fill: '#e2e8f0', fontSize: 10, fontFamily: 'ui-monospace, monospace' },
        labelBgStyle: { fill: '#0f172a', fillOpacity: 0.9 },
        labelBgPadding: [4, 2] as [number, number],
        markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 16, height: 16 },
        data: { backend: e },
      }
    })

    return { flowNodes: placed, flowEdges: edges }
  }, [graph])

  if (!graph || graph.nodes.length === 0) {
    return (
      <div className="flex h-[520px] items-center justify-center rounded-xl border border-slate-800 bg-slate-900/60 text-sm text-slate-400">
        No attack graph data loaded for this case.
      </div>
    )
  }

  return (
    <div className="space-y-4">
      {/* Legend & Summary Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          {(Object.keys(NODE_META) as GraphNodeType[]).map((t) => (
            <span
              key={t}
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-medium ${NODE_META[t].border} ${NODE_META[t].bg} ${NODE_META[t].text}`}
            >
              <NodeIcon type={t} />
              {t} ({graph.summary.nodes_by_type[t] ?? 0})
            </span>
          ))}
        </div>
        <div className="font-mono text-slate-400">
          {graph.summary.node_count} nodes · {graph.summary.edge_count} edges ·{' '}
          {graph.summary.is_weakly_connected ? (
            <span className="text-emerald-400">connected</span>
          ) : (
            <span>{graph.summary.connected_components} components</span>
          )}
        </div>
      </div>

      {/* Graph Canvas + Detail Drawer */}
      <div className="relative h-[620px] overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
        <ReactFlow
          nodes={flowNodes}
          edges={flowEdges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          minZoom={0.25}
          maxZoom={2}
          onNodeClick={(_, node) => {
            setSelectedEdge(null)
            setSelectedNode(node.data.backend)
          }}
          onEdgeClick={(_, edge) => {
            setSelectedNode(null)
            const be = (edge.data as { backend?: BackendGraphEdge } | undefined)?.backend ?? null
            setSelectedEdge(be)
          }}
          onPaneClick={() => {
            setSelectedNode(null)
            setSelectedEdge(null)
          }}
        >
          <Background color="#1e293b" gap={20} size={1} />
          <Controls />
          <MiniMap
            nodeColor={(n) => {
              const be = (n.data as CyberNodeData | undefined)?.backend
              return be ? NODE_META[be.type]?.mini ?? '#64748b' : '#64748b'
            }}
          />
        </ReactFlow>

        {(selectedNode || selectedEdge) && (
          <aside className="absolute right-3 top-3 z-20 max-h-[calc(100%-24px)] w-96 overflow-y-auto rounded-xl border border-slate-700 bg-slate-900/95 p-4 shadow-2xl backdrop-blur-md">
            <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {selectedNode ? `Node · ${selectedNode.type}` : 'Edge Evidence'}
                </div>
                <div className="mt-0.5 break-all text-sm font-semibold text-slate-100">
                  {selectedNode ? selectedNode.label : selectedEdge?.relation}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setSelectedNode(null)
                  setSelectedEdge(null)
                }}
                className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                aria-label="Close inspector"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {selectedEdge && (
              <div className="mt-3 space-y-3 text-xs">
                <div>
                  <div className="text-slate-500">Relationship</div>
                  <div className="mt-0.5 font-mono text-slate-200">
                    {selectedEdge.source} → {selectedEdge.target}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Timestamp (UTC)</div>
                  <div className="mt-0.5 font-mono text-cyan-300">
                    {selectedEdge.timestamp_utc || 'UNDATED'}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Event ID</div>
                  <div className="mt-0.5 break-all rounded bg-slate-950 p-2 font-mono text-[11px] text-slate-200">
                    {selectedEdge.event_id}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Raw Evidence SHA-256</div>
                  <div className="mt-0.5 break-all rounded bg-slate-950 p-2 font-mono text-[11px] text-emerald-300">
                    {selectedEdge.sha256}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Metadata</div>
                  <pre className="mt-0.5 overflow-x-auto rounded bg-slate-950 p-2 font-mono text-[10px] text-slate-300">
                    {JSON.stringify(selectedEdge.data, null, 2)}
                  </pre>
                </div>
              </div>
            )}

            {selectedNode && (
              <div className="mt-3 space-y-3 text-xs">
                <div>
                  <div className="text-slate-500">Canonical Node ID</div>
                  <div className="mt-0.5 break-all rounded bg-slate-950 p-2 font-mono text-[11px] text-slate-200">
                    {selectedNode.id}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Node Attributes</div>
                  <pre className="mt-0.5 overflow-x-auto rounded bg-slate-950 p-2 font-mono text-[10px] text-slate-300">
                    {JSON.stringify(selectedNode.data, null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </aside>
        )}
      </div>
    </div>
  )
}
