import { Cpu, FileCode2, Globe, Server, TriangleAlert, User } from 'lucide-react'
import type { BackendGraphEdge, BackendGraphNode, GraphNodeType } from '../types'

export const META = {
  Host: { color: '#44eaff', icon: Server },
  User: { color: '#48edaa', icon: User },
  Process: { color: '#629aff', icon: Cpu },
  File: { color: '#c3d3ea', icon: FileCode2 },
  Network: { color: '#c48aff', icon: Globe },
  GAP_EVENT: { color: '#ffb43e', icon: TriangleAlert },
}

export type Selection = { node?: BackendGraphNode; edges: BackendGraphEdge[] }
export type SpatialNode = {
  id: string
  label: string
  type: GraphNodeType
  column: number
  row: number
}

export type SceneLink = {
  items: BackendGraphEdge[]
  color: string
}

export interface SceneProps {
  nodes: SpatialNode[]
  links: SceneLink[]
  selected?: string
  onNode: (id: string) => void
  onLink: (items: BackendGraphEdge[]) => void
  onClear: () => void
  onUnavailable: () => void
}
