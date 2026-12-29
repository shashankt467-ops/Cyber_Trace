import { useMemo, useState } from 'react'
import { AlertTriangle, Clock, Search, ShieldAlert } from 'lucide-react'
import { formatUtc, shortHash } from '../api'
import type { GapsResponse, GraphResponse } from '../types'

interface TimelineGapsViewProps {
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
  clockJumpMs?: number
  uncertaintyMs?: number
  confidence?: string
}

export default function TimelineGapsView({ gaps, graph }: TimelineGapsViewProps) {
  const [search, setSearch] = useState('')
  const [filterType, setFilterType] = useState<'ALL' | 'GAP_EVENT' | 'EVENT'>('ALL')
  const [filterKind, setFilterKind] = useState<string>('ALL')

  const rows = useMemo<UnifiedRow[]>(() => {
    const items: UnifiedRow[] = []

    for (const g of gaps?.gaps ?? []) {
      const ref = g.evidence_refs[0]
      const jumpMs =
        typeof g.details.clock_jump_ms === 'number' ? g.details.clock_jump_ms : undefined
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
        clockJumpMs: jumpMs,
        uncertaintyMs,
        confidence: g.confidence,
      })
    }

    for (const e of graph?.edges ?? []) {
      if (e.relation === 'LOG_GAP_AT') continue
      items.push({
        id: `edge-${e.id}`,
        rowType: 'EVENT',
        timestampMs: e.timestamp_ms,
        kind: e.relation,
        host: e.target.startsWith('host:') ? e.target.slice(5) : e.source.split(':')[1] || '—',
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
        r.host.toLowerCase().includes(q) ||
        r.summary.toLowerCase().includes(q) ||
        r.eventId.toLowerCase().includes(q) ||
        r.sha256.toLowerCase().includes(q)
      )
    })
  }, [rows, search, filterType, filterKind])

  return (
    <div className="space-y-4">
      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="relative min-w-[240px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search host, kind, event_id, SHA-256…"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <div className="flex rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-xs">
          {(['ALL', 'GAP_EVENT', 'EVENT'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setFilterType(t)}
              className={`rounded-md px-3 py-1.5 font-medium transition ${
                filterType === t
                  ? 'bg-cyan-500/20 text-cyan-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {t === 'ALL' ? 'All Rows' : t === 'GAP_EVENT' ? 'Gaps Only' : 'Timeline Events'}
            </button>
          ))}
        </div>

        <select
          value={filterKind}
          onChange={(e) => setFilterKind(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="ALL">All Kinds / Relations</option>
          {kinds.map((k) => (
            <option key={k} value={k}>
              {k}
            </option>
          ))}
        </select>

        <div className="font-mono text-xs text-slate-500">
          {filtered.length} / {rows.length} rows
        </div>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Timestamp (UTC)</th>
                <th className="px-4 py-3">Type / Badge</th>
                <th className="px-4 py-3">Host</th>
                <th className="px-4 py-3">Description</th>
                <th className="px-4 py-3">Event ID</th>
                <th className="px-4 py-3">SHA-256</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filtered.map((row) => {
                const isGap = row.rowType === 'GAP_EVENT'
                const isClockJump = row.kind === 'CLOCK_JUMP'
                return (
                  <tr
                    key={row.id}
                    className={
                      isClockJump
                        ? 'bg-amber-950/20 hover:bg-amber-950/35'
                        : isGap
                          ? 'bg-rose-950/15 hover:bg-rose-950/30'
                          : 'hover:bg-slate-800/40'
                    }
                  >
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-300">
                      {formatUtc(row.timestampMs)}
                      {isClockJump && row.uncertaintyMs !== undefined && (
                        <div className="mt-1 inline-flex items-center gap-1 rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200">
                          <Clock className="h-3 w-3" />
                          ORDER_UNCERTAIN ±{(row.uncertaintyMs / 1000).toFixed(0)}s
                          {row.clockJumpMs !== undefined ? ` (${row.clockJumpMs} ms)` : ''}
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      {isGap ? (
                        <span
                          className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            isClockJump
                              ? 'bg-amber-500/20 text-amber-300'
                              : 'bg-rose-500/20 text-rose-300'
                          }`}
                        >
                          {isClockJump ? (
                            <AlertTriangle className="h-3 w-3" />
                          ) : (
                            <ShieldAlert className="h-3 w-3" />
                          )}
                          {row.kind}
                        </span>
                      ) : (
                        <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                          {row.kind}
                        </span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-200">
                      {row.host}
                    </td>
                    <td className="max-w-md px-4 py-3 text-slate-300">{row.summary}</td>
                    <td
                      className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-400"
                      title={row.eventId}
                    >
                      {shortHash(row.eventId, 8)}
                    </td>
                    <td
                      className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-emerald-400/90"
                      title={row.sha256}
                    >
                      {shortHash(row.sha256, 8)}
                    </td>
                  </tr>
                )
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                    No matching timeline events or GAP_EVENT entries.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
