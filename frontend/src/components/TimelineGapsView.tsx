import { useMemo, useState } from 'react'
import { AlertTriangle, Search } from 'lucide-react'
import { formatUtc, shortHash } from '../api'
import { count, Empty, gapLabel, gapName } from './Display'
import type { GapEvent, GapsResponse, GraphResponse } from '../types'

interface TimelineGapsViewProps {
  initialKind: string
  gaps: GapsResponse | null
  graph: GraphResponse | null
}

interface UnifiedRow {
  id: string
  rowType: 'GAP_EVENT' | 'EVENT'
  timestampMs: number | null
  kind: string
  host: string
  summary: string
  eventId: string
  sha256: string
  gap?: GapEvent
  uncertaintyMs?: number
  confidence?: string
}

export default function TimelineGapsView({ gaps, graph, initialKind }: TimelineGapsViewProps) {
  const [search, setSearch] = useState('')
  const [filterType, setFilterType] = useState<'ALL' | 'GAP_EVENT' | 'EVENT'>('ALL')
  const [filterKind, setFilterKind] = useState(initialKind)

  const rows = useMemo<UnifiedRow[]>(() => {
    const items: UnifiedRow[] = []

    for (const g of gaps?.gaps ?? []) {
      const ref = g.evidence_refs[0]
      const uncertaintyMs =
        typeof g.details.uncertainty_window_ms === 'number'
          ? g.details.uncertainty_window_ms
          : undefined
      items.push({
        id: `gap-${g.gap_id}`,
        rowType: 'GAP_EVENT',
        timestampMs: g.start_ms,
        kind: g.kind,
        host: g.host || 'unknown',
        summary: g.explanation,
        eventId: ref?.event_id ?? '—',
        sha256: ref?.sha256 ?? '—',
        gap: g,
        uncertaintyMs,
        confidence: g.confidence,
      })
    }

    const hosts = new Map(graph?.nodes.map(n => [n.id, n.data.host]))
    for (const e of graph?.edges ?? []) {
      if (e.relation === 'LOG_GAP_AT') continue
      items.push({
        id: `edge-${e.id}`,
        rowType: 'EVENT',
        timestampMs: e.timestamp_ms,
        kind: e.relation,
        host: String(hosts.get(e.target) ?? hosts.get(e.source) ?? '—'),
        summary: `${e.source} → ${e.target}`,
        eventId: e.event_id,
        sha256: e.sha256,
      })
    }

    items.sort((a, b) => {
      if (a.timestampMs === null && b.timestampMs === null) return a.id.localeCompare(b.id)
      if (a.timestampMs === null) return 1
      if (b.timestampMs === null) return -1
      return a.timestampMs - b.timestampMs || a.id.localeCompare(b.id)
    })

    return items
  }, [gaps, graph])

  const kinds = useMemo(() => {
    return Array.from(new Set(rows.map((r) => r.kind))).sort()
  }, [rows])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return rows.filter((r) => {
      if (filterType !== 'ALL' && r.rowType !== filterType) return false
      if (filterKind !== 'ALL' && r.kind !== filterKind) return false
      if (!q) return true
      return (
        r.kind.toLowerCase().includes(q) ||
        gapName(r.kind).toLowerCase().includes(q) ||
        r.host.toLowerCase().includes(q) ||
        r.summary.toLowerCase().includes(q) ||
        r.eventId.toLowerCase().includes(q) ||
        r.sha256.toLowerCase().includes(q)
      )
    })
  }, [rows, search, filterType, filterKind])

  return (
    <>
      <div className="page-heading">
        <h1>Timeline &amp; gaps</h1>
        {gaps && <span className="blind flex items-center gap-2"><AlertTriangle size={16} />{count(gaps.summary.total)} blind spots</span>}
      </div>
      <section className="panel overflow-hidden">
        <div className="toolbar">
          <label className="field min-w-48 flex-1">
            <Search size={16} />
            <input type="search" value={search} aria-label="Search timeline"
              onChange={e => setSearch(e.target.value)} placeholder="Search host, kind, event ID or SHA-256" />
          </label>
          <div className="segments">
            {(['ALL', 'GAP_EVENT', 'EVENT'] as const).map(t => (
              <button key={t} aria-pressed={filterType === t}
                onClick={() => { setFilterType(t); setFilterKind('ALL') }}>
                {t === 'ALL' ? 'All' : t === 'GAP_EVENT' ? 'Gaps only' : 'Events only'}
              </button>
            ))}
          </div>
          <select value={filterKind} aria-label="Filter by kind" onChange={e => setFilterKind(e.target.value)}>
            <option value="ALL">All kinds</option>
            {kinds.filter(k => filterType === 'ALL' || rows.some(r => r.kind === k && r.rowType === filterType))
              .map(k => <option key={k} value={k}>{gapName(k)}</option>)}
          </select>
          {graph && <span className="muted">{count(filtered.length)} / {count(rows.length)} rows</span>}
        </div>
        {!gaps ? <Empty /> : !filtered.length ? <Empty title="No matching rows" detail="Check the search text and filters." /> :
          <div className="timeline-scroll">
            <table>
              <thead><tr>
                <th>Timestamp (UTC)</th><th>Event type</th><th>Host</th>
                <th>Relationship</th><th>Event ID</th><th>SHA-256</th>
              </tr></thead>
              <tbody>
                {filtered.map(r => r.gap ? (
                  <tr key={r.id} className="gap-band">
                    <td colSpan={6}>
                      <div className="gap-heading">
                        <AlertTriangle size={17} /><b>{gapLabel(r.gap)}</b>
                        <span>{r.host} · {r.gap.channel || 'Unknown channel'}</span>
                        <code className="ml-auto">{formatUtc(r.timestampMs)}</code>
                      </div>
                      <div className="gap-detail">
                        <span>{r.summary}</span>
                        {r.uncertaintyMs !== undefined && <b>Order uncertain ±{r.uncertaintyMs / 1000}s</b>}
                      </div>
                      <details>
                        <summary>{r.confidence} confidence · {r.gap.evidence_refs.length} evidence reference{r.gap.evidence_refs.length === 1 ? '' : 's'}</summary>
                        <div>GAP_EVENT · {r.gap.kind}</div>
                        {r.gap.end_ms != null && <div>Window end · {formatUtc(r.gap.end_ms)}</div>}
                        {r.gap.evidence_refs.map((ref, i) => <code key={i}>{ref.role} · Event ID {ref.event_id} · SHA-256 {ref.sha256}</code>)}
                      </details>
                    </td>
                  </tr>
                ) : (
                  <tr className="timeline-event" key={r.id}>
                    <td><code>{formatUtc(r.timestampMs)}</code></td>
                    <td title={r.kind}><span className="raw">{gapName(r.kind)}</span></td>
                    <td>{r.host}</td>
                    <td className="break-all">{r.summary}</td>
                    <td title={r.eventId}><span className="compact-label">Event ID </span><code>{shortHash(r.eventId, 6)}</code></td>
                    <td title={r.sha256}><span className="compact-label">SHA-256 </span><code>{shortHash(r.sha256, 6)}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        }
      </section>
    </>
  )
}
