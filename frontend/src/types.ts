export interface EvidenceRef {
  event_id: string
  source_file_id: string
  byte_offset: number
  byte_length: number
  ordinal: number
  locator_kind: string
  sha256: string
  role: string
}

export interface GapEvent {
  gap_id: string
  kind: string
  host: string | null
  channel: string | null
  start_ms: number | null
  end_ms: number | null
  confidence: string
  explanation: string
  details: Record<string, unknown>
  evidence_refs: EvidenceRef[]
}

export interface BenignRestart {
  host: string | null
  stop_event_id: string
  stop_sha256: string
  start_event_id: string
  start_sha256: string
  restart_delta_ms: number
  disposition: string
}

export interface GapsResponse {
  case_id: string
  gaps: GapEvent[]
  summary: {
    total: number
    by_kind: Record<string, number>
  }
  diagnostics: {
    benign_restarts: BenignRestart[]
  }
}

export interface Finding {
  finding_id: string
  rule_id: string
  title: string
  level: string
  mitre: string[]
  disposition: 'ACTIVE' | 'SUPPRESSED'
  first_seen_ms: number | null
  last_seen_ms: number | null
  claim_key: string
  summary: string
  parameters: Record<string, unknown>
  suppression: {
    policy_id: string
    version: string
    reason: string
  } | null
  evidence_refs: EvidenceRef[]
}

export interface CorrelationsResponse {
  case_id: string
  findings: Finding[]
  summary: {
    total: number
    returned: number
    active_count: number
    suppressed_count: number
    by_rule_active: Record<string, number>
    by_rule_suppressed: Record<string, number>
  }
  rules_evaluated: string[]
}

export type GraphNodeType = 'Host' | 'User' | 'Process' | 'File' | 'Network' | 'GAP_EVENT'

export interface BackendGraphNode {
  id: string
  type: GraphNodeType
  label: string
  data: Record<string, unknown>
}

export interface BackendGraphEdge {
  id: string
  source: string
  target: string
  relation: string
  label: string
  timestamp_ms: number | null
  timestamp_utc: string | null
  event_id: string
  sha256: string
  data: Record<string, unknown>
}

export interface GraphResponse {
  case_id: string
  nodes: BackendGraphNode[]
  edges: BackendGraphEdge[]
  summary: {
    node_count: number
    edge_count: number
    nodes_by_type: Record<string, number>
    edges_by_relation: Record<string, number>
    connected_components: number
    is_weakly_connected: boolean
    largest_component_size: number
  }
}

export interface AuditHead {
  seq: number
  entry_hash: string
}

export interface OpenCustody {
  total_raw_events: number
  source_file_count: number
  audit_chain_head: AuditHead
  sealed: boolean
  integrity_ok: boolean
}

export interface ImportReceipt {
  files: Array<{ source_file_id: string; records: number; sha256: string; parser: string; warnings: string[] }>
  checkpoint: AuditHead
}

export interface ManifestResponse {
  bundle_id?: string
  bundle_sha256: string
  records_sha256: string
  checkpoint: AuditHead
  manifest: {
    version: number
    bundle_id: string
    files: Array<{
      source_file_id: string
      original_name: string
      byte_size: number
      sha256: string
      parser: string
      details: {
        records: number
        records_digest: string
        warnings: string[]
      }
    }>
  }
}

export interface VerifyResponse {
  status: 'PASS' | 'UNANCHORED' | 'FAIL'
  integrity_ok: boolean
  mismatches: string[]
  checked_through?: AuditHead
  files?: number
  records?: number
  checks?: string[]
  checkpoint_status?: string
  checkpoint?: AuditHead
}

export type ReportFormat = 'json' | 'md' | 'csv'

export type NavTab = 'overview' | 'explorer' | 'graph' | 'timeline' | 'correlations' | 'report'

export interface LogRow extends Omit<EvidenceRef, 'role'> {
  time: number | null
  class_uid: number
  code: string | null
  host: string | null
  account: string | null
  activity: string | null
  parser: string
  observed: string | null
  prior_count: number | null
}

export interface LogResults {
  case_id: string
  total: number
  review_count: number
  min_history: number
  rows: LogRow[]
  histogram: { start: number | null; end: number | null; counts: number[]; timed: number }
}
