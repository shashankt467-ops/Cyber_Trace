import { Component, lazy, Suspense, type ReactNode, useCallback, useEffect, useMemo, useState } from 'react'
import {
  Background, Controls, Handle, MarkerType, MiniMap, Position, ReactFlow,
  type Edge, type Node, type NodeProps, useReactFlow,
} from '@xyflow/react'
import {
  Box, ChevronLeft, ChevronRight, PanelsTopLeft, X,
} from 'lucide-react'
import { formatUtc } from '../api'
import type { BackendGraphEdge, BackendGraphNode, GapsResponse, GraphNodeType, GraphResponse } from '../types'
import { count, Empty, EvidenceValue } from './Display'

import { META, type SceneLink, type Selection } from './graphModel'

const AttackScene = lazy(() => import('./AttackScene'))

// A missing WebGL driver (or a lost context) must not lock out the evidence.
class SceneBoundary extends Component<{ children: ReactNode; unavailable: () => void }> {
  state = { failed: false }
  static getDerivedStateFromError() { return { failed: true } }
  componentDidCatch() { this.props.unavailable() }
  render() { return this.state.failed ? null : this.props.children }
}
type Entity = Node<{ item: BackendGraphNode; verticalIn: boolean; verticalOut: boolean }, 'entity'>
type Link = Edge<SceneLink>

function EntityNode({ data }: NodeProps<Entity>) {
  const { type, label } = data.item
  const { color, icon: Icon } = META[type]
  return (
    <div className={`entity ${type}`} style={{ color }} title={label}>
      <Handle type="target" position={Position.Left} id="left" />
      {data.verticalIn && <Handle type="target" position={Position.Top} id="top" />}
      {data.verticalOut && <Handle type="source" position={Position.Bottom} id="bottom" />}
      <div className="entity-type"><Icon size={16} />{type}</div>
      <strong>{label}</strong>
      <Handle type="source" position={Position.Right} id="right" />
    </div>
  )
}
const nodeTypes = { entity: EntityNode }

function layout(graph: GraphResponse) {
  // Give staged execution and outbound traffic their own lanes.
  const executed = new Set(graph.edges.filter(e => e.relation === 'EXECUTED_ARTIFACT').map(e => e.target))
  const vertical = graph.edges.filter(e => executed.has(e.target))
  const verticalSources = new Set(vertical.map(e => e.source))
  const columns: Record<GraphNodeType, number> = { Network: 0, User: 1, Host: 2, Process: 3, File: 4, GAP_EVENT: 1 }
  const rows = new Map<number, number>()
  const lowerRow = Math.max(2, graph.nodes.filter(n => n.type === 'File').length + 1,
    graph.nodes.filter(n => n.type === 'Process' && !executed.has(n.id)).length + 1)
  const nodes: Entity[] = [...graph.nodes].sort((a, b) =>
    Number(a.type === 'GAP_EVENT') - Number(b.type === 'GAP_EVENT')
  ).map(item => {
    const outbound = item.type === 'Network' && item.data.direction === 'outbound'
    const verticalIn = executed.has(item.id)
    const col = outbound ? 4 : columns[item.type]
    const lane = col + (verticalIn || outbound ? 5 : 0)
    const row = rows.get(lane) ?? (lane >= 5 ? lowerRow : 0)
    rows.set(lane, row + 1)
    return {
      id: item.id, type: 'entity', ariaLabel: item.type + ' ' + item.label,
      data: { item, verticalIn, verticalOut: verticalSources.has(item.id) },
      position: { x: col * 242, y: row * 120 + (item.type === 'Host' ? 100 : 0) },
    }
  })

  // Parallel login attempts share a path. Keep every edge in the inspector.
  const paths = new Map<string, BackendGraphEdge[]>()
  for (const edge of graph.edges) {
    const key = JSON.stringify([edge.source, edge.target])
    const items = paths.get(key) ?? []
    items.push(edge)
    paths.set(key, items)
  }
  const links: SceneLink[] = Array.from(paths.values(), items => {
    const { relation } = items[0]
    const isGap = relation === 'LOG_GAP_AT'
    const stroke = isGap ? META.GAP_EVENT.color :
      items.some(e => ['FAILED_LOGIN', 'CONNECTED_OUTBOUND'].includes(e.relation)) ? '#ff758d' : '#5fc5ff'
    return { items, color: stroke }
  })
  const edges: Link[] = links.map(({ items, color: stroke }) => {
    const { id, source, target, relation } = items[0]
    return {
      sourceHandle: executed.has(target) ? 'bottom' : 'right',
      targetHandle: executed.has(target) ? 'top' : 'left',
      id, source, target, data: { items, color: stroke }, interactionWidth: 26,
      ariaLabel: `${source} to ${target}, ${items.length} relationships`,
      label: items.length > 1 ? '×' + count(items.length) : undefined,
      labelStyle: { fill: '#f1f6ff', fontSize: 13 }, labelBgStyle: { fill: '#213348' },
      style: { stroke, strokeWidth: 2, strokeDasharray: relation === 'LOG_GAP_AT' ? '6 5' : undefined },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke },
    }
  })
  const spatial = nodes.map(({ data: { item }, position }) => ({
    id: item.id, label: item.label, type: item.type, column: position.x / 242, row: position.y / 120,
  }))
  return { nodes, edges, spatial, links }
}

function Inspector({ selection: { node, edges }, gaps, close }: {
  selection: Selection; gaps: GapsResponse | null; close: () => void
}) {
  const [index, setIndex] = useState(0)
  const edge = edges[index]
  // A gap without a known host can lack a graph edge. Use its cited record.
  const gap = node?.type === 'GAP_EVENT' ? gaps?.gaps.find(g => g.gap_id === node.data.gap_id) : undefined
  const ref = edge ?? gap?.evidence_refs[index]
  const length = edges.length || gap?.evidence_refs.length || 0
  return (
    <aside className="inspector" aria-label="Evidence inspector">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="eyebrow">{node ? node.type : 'Relationship'} · Evidence</div>
          <h2>{node?.label ?? edge?.relation}</h2>
          {node && <code className="muted">{node.id}</code>}
        </div>
        <button className="icon-button" aria-label="Close inspector" onClick={close}><X size={18} /></button>
      </div>
      {ref ? <>
        <div className="paging">
          {edges.length ? 'Linked edge' : 'Citation'} {index + 1} of {count(length)}
          <button className="icon-button ml-auto" aria-label="Previous witness" disabled={!index}
            onClick={() => setIndex(index - 1)}><ChevronLeft size={17} /></button>
          <button className="icon-button" aria-label="Next witness" disabled={index + 1 >= length}
            onClick={() => setIndex(index + 1)}><ChevronRight size={17} /></button>
        </div>
        {edge && <div className="relationship">
          <strong>{edge.relation}</strong>
          <code>{edge.source} → {edge.target}</code>
        </div>}
        <EvidenceValue label={edge ? 'Timestamp (UTC)' : 'Gap start (UTC)'}
          value={edge ? edge.timestamp_utc || formatUtc(edge.timestamp_ms) : formatUtc(gap?.start_ms)} />
        <EvidenceValue label="Event ID" value={ref.event_id} />
        <EvidenceValue label="Record SHA-256" value={ref.sha256} />
      </> : <p className="my-4 muted">No linked evidence supplied for this entity.</p>}
      {node && <details><summary>Node attributes</summary><pre>{JSON.stringify(node.data, null, 2)}</pre></details>}
      {edge && <details><summary>Edge attributes</summary><pre>{JSON.stringify(edge.data, null, 2)}</pre></details>}
    </aside>
  )
}

function FitCanvas({ open }: { open: boolean }) {
  const { fitView } = useReactFlow()
  useEffect(() => {
    const frame = requestAnimationFrame(() => { void fitView({ padding: 0.12, maxZoom: 1.2 }) })
    return () => cancelAnimationFrame(frame)
  }, [open, fitView])
  return null
}

export default function AttackGraphView({ graph, gaps }: { graph: GraphResponse | null; gaps: GapsResponse | null }) {
  const [mode, setMode] = useState<'3D' | '2D'>('3D')
  const [unavailable, setUnavailable] = useState(false)
  const [selection, setSelection] = useState<Selection | null>(null)
  const flow = useMemo(() => graph && layout(graph), [graph])
  const summary = graph?.summary
  const fallback = useCallback(() => {
    setMode('2D')
    setUnavailable(true)
  }, [])
  const inspectNode = useCallback((n: Entity) => {
    if (graph) setSelection({ node: n.data.item, edges: graph.edges.filter(e => e.source === n.id || e.target === n.id) })
  }, [graph])
  const inspectSelection = useCallback(({ nodes, edges }: { nodes: Entity[]; edges: Link[] }) => {
    if (nodes[0]) inspectNode(nodes[0])
    else if (edges[0]?.data) setSelection({ edges: edges[0].data.items })
  }, [inspectNode])
  return (
    <>
      <div className="page-heading">
        <h1>Attack graph</h1>
        <div className="graph-actions">
          {summary && <span className="muted">{count(summary.node_count)} nodes · {count(summary.edge_count)} edges · {count(summary.connected_components)} component{summary.connected_components === 1 ? '' : 's'}</span>}
          <div className="segments" role="group" aria-label="Graph view">
            <button aria-pressed={mode === '2D'} onClick={() => setMode('2D')}><PanelsTopLeft size={15} />2D</button>
            <button aria-pressed={mode === '3D'} onClick={() => { setUnavailable(false); setMode('3D') }}><Box size={16} />3D</button>
          </div>
        </div>
      </div>
      <section className="panel overflow-hidden">
        <div className="legend">
          {(Object.keys(META) as GraphNodeType[]).map(type => {
            const { icon: Icon, color } = META[type]
            return <span key={type} style={{ color }}><Icon size={16} />{type} {summary && count(summary.nodes_by_type[type] ?? 0)}</span>
          })}
        </div>
        {unavailable && <div className="renderer-note" role="status">3D rendering unavailable. Using the 2D graph.</div>}
        <div className="canvas" onKeyDown={e => { if (e.key === 'Escape') setSelection(null) }}>
          {mode === '3D' && (!graph || flow?.nodes.length) ? (
            <SceneBoundary unavailable={fallback}>
              <Suspense fallback={<div className="empty w-full">Preparing 3D view…</div>}>
                <AttackScene nodes={flow?.spatial ?? []} links={flow?.links ?? []}
                  selected={selection?.node?.id ?? selection?.edges[0]?.id}
                  onNode={id => {
                    const node = flow?.nodes.find(n => n.id === id)
                    if (node) inspectNode(node)
                  }}
                  onLink={edges => setSelection({ edges })}
                  onClear={() => setSelection(null)} onUnavailable={fallback} />
              </Suspense>
            </SceneBoundary>
          ) : graph && flow?.nodes.length ? (
            <div className="min-w-0 flex-1">
              <ReactFlow<Entity, Link>
                defaultNodes={flow.nodes} defaultEdges={flow.edges} nodeTypes={nodeTypes} fitView minZoom={0.1} maxZoom={2.5}
                nodesDraggable={false} nodesConnectable={false} deleteKeyCode={null} multiSelectionKeyCode={null}
                onSelectionChange={inspectSelection}
                onNodeClick={(_, n) => inspectNode(n)}
                onEdgeClick={(_, e) => { if (e.data) setSelection({ edges: e.data.items }) }}
                onPaneClick={() => setSelection(null)}
              >
                <FitCanvas open={!!selection} />
                <Background color="#2d4257" gap={19} size={1.3} />
                <Controls showInteractive={false} />
                {flow.nodes.length > 14 && <MiniMap<Entity> nodeColor={n => META[n.data.item.type].color} maskColor="#07121c99" />}
              </ReactFlow>
            </div>
          ) : <div className="w-full self-center">{graph
            ? <Empty title="No graph nodes" detail="This case has no linked entities." /> : <Empty />}</div>}
          {selection && <Inspector key={selection.node?.id ?? selection.edges[0].id}
            selection={selection} gaps={gaps} close={() => setSelection(null)} />}
        </div>
      </section>
    </>
  )
}
