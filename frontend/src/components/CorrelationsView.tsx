import { useMemo, useState } from 'react'
import { ChevronDown, ChevronRight, Eye, EyeOff, ShieldAlert } from 'lucide-react'
import { formatUtc } from '../api'
import type { CorrelationsResponse } from '../types'

interface CorrelationsViewProps {
  correlations: CorrelationsResponse | null
  includeSuppressed: boolean
  onToggleSuppressed: (value: boolean) => void
  loading: boolean
}

const LEVEL_BADGE: Record<string, string> = {
  critical: 'bg-red-500/25 text-red-300 border-red-500/40',
  high: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  informational: 'bg-slate-700/60 text-slate-300 border-slate-600/60',
}

export default function CorrelationsView({
  correlations,
  includeSuppressed,
  onToggleSuppressed,
  loading,
}: CorrelationsViewProps) {
  const [ruleFilter, setRuleFilter] = useState<string>('ALL')
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})

  const findings = useMemo(() => {
    const list = correlations?.findings ?? []
    if (ruleFilter === 'ALL') return list
    return list.filter((f) => f.rule_id === ruleFilter)
  }, [correlations, ruleFilter])

  const rules = correlations?.rules_evaluated ?? []
  const displayLimit = 100
  const visible = findings.slice(0, displayLimit)

  return (
    <div className="space-y-4">
      {/* Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex flex-wrap items-center gap-3">
          {/* Toggle switch for include_suppressed */}
          <button
            type="button"
            role="switch"
            aria-checked={includeSuppressed}
            onClick={() => onToggleSuppressed(!includeSuppressed)}
            className={`inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium transition ${
              includeSuppressed
                ? 'border-amber-500/50 bg-amber-950/30 text-amber-200'
                : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-slate-500'
            }`}
          >
            {includeSuppressed ? <Eye className="h-4 w-4" /> : <EyeOff className="h-4 w-4" />}
            <span>include_suppressed: {includeSuppressed ? 'ON' : 'OFF'}</span>
          </button>

          <select
            value={ruleFilter}
            onChange={(e) => setRuleFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="ALL">All Rules</option>
            {rules.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-3 font-mono text-xs">
          <span className="text-rose-300">
            ACTIVE: {correlations?.summary.active_count ?? 0}
          </span>
          <span className="text-slate-400">
            SUPPRESSED: {correlations?.summary.suppressed_count.toLocaleString() ?? 0}
          </span>
          {loading && <span className="text-cyan-400">Refreshing…</span>}
        </div>
      </div>

      {/* Findings List */}
      <div className="space-y-3">
        {visible.map((f) => {
          const isOpen = !!expanded[f.finding_id]
          const isSuppressed = f.disposition === 'SUPPRESSED'
          return (
            <div
              key={f.finding_id}
              className={`rounded-xl border transition ${
                isSuppressed
                  ? 'border-slate-800 bg-slate-900/40 opacity-85'
                  : 'border-slate-700 bg-slate-900/80'
              }`}
            >
              <button
                type="button"
                onClick={() =>
                  setExpanded((prev) => ({ ...prev, [f.finding_id]: !prev[f.finding_id] }))
                }
                className="flex w-full items-start justify-between gap-4 p-4 text-left"
              >
                <div className="flex items-start gap-3">
                  {isOpen ? (
                    <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                  ) : (
                    <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                  )}
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
                          LEVEL_BADGE[f.level] ?? LEVEL_BADGE.informational
                        }`}
                      >
                        {f.level}
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          isSuppressed
                            ? 'bg-slate-800 text-slate-400'
                            : 'bg-rose-500/20 text-rose-300'
                        }`}
                      >
                        {f.disposition}
                      </span>
                      <code className="text-xs text-cyan-300">{f.rule_id}</code>
                      {f.mitre.map((t) => (
                        <span
                          key={t}
                          className="rounded bg-indigo-500/20 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300"
                        >
                          {t}
                        </span>
                      ))}
                    </div>
                    <div className="text-sm font-medium text-slate-100">{f.title}</div>
                    <div className="text-xs text-slate-400">{f.summary}</div>
                    {f.suppression && (
                      <div className="rounded-md border border-slate-800 bg-slate-950/60 px-2.5 py-1.5 text-[11px] text-slate-400">
                        <span className="font-mono text-slate-300">
                          {f.suppression.policy_id}
                        </span>{' '}
                        — {f.suppression.reason}
                      </div>
                    )}
                  </div>
                </div>

                <div className="shrink-0 text-right font-mono text-[11px] text-slate-500">
                  <div>{formatUtc(f.first_seen_ms)}</div>
                  <div className="mt-1 text-slate-400">{f.evidence_refs.length} ref(s)</div>
                </div>
              </button>

              {isOpen && (
                <div className="border-t border-slate-800 bg-slate-950/60 px-4 py-3 text-xs">
                  <div className="mb-2 flex flex-wrap items-center gap-4 text-[11px] text-slate-400">
                    <span>
                      finding_id: <code className="text-slate-300">{f.finding_id}</code>
                    </span>
                    <span>
                      claim_key: <code className="text-slate-300">{f.claim_key}</code>
                    </span>
                  </div>
                  <div className="space-y-1.5">
                    {f.evidence_refs.map((ref, i) => (
                      <div
                        key={`${ref.event_id}-${i}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 font-mono text-[11px]"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
                            {ref.role}
                          </span>
                          <span className="text-slate-200">{ref.event_id}</span>
                        </div>
                        <span className="break-all text-emerald-400">{ref.sha256}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )
        })}

        {findings.length > displayLimit && (
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 px-4 py-3 text-center text-xs text-slate-400">
            Showing first {displayLimit} of {findings.length.toLocaleString()} findings. Filter by
            rule or toggle <code className="text-slate-200">include_suppressed</code> OFF to focus
            on active threats.
          </div>
        )}

        {findings.length === 0 && (
          <div className="flex items-center justify-center gap-2 rounded-xl border border-slate-800 bg-slate-900/60 py-12 text-sm text-slate-400">
            <ShieldAlert className="h-4 w-4 text-slate-500" />
            No findings match the current filter.
          </div>
        )}
      </div>
    </div>
  )
}
