import { useState } from 'react'
import { ChevronRight, LoaderCircle, ShieldAlert } from 'lucide-react'
import { formatUtc } from '../api'
import type { CorrelationsResponse } from '../types'
import { count, Empty, findingName, ruleName } from './Display'

interface Props {
  initialRule: string
  correlations: CorrelationsResponse | null
  includeSuppressed: boolean
  onToggleSuppressed: (value: boolean) => void
  loading: boolean
  busy: boolean
}

export default function CorrelationsView({ correlations, includeSuppressed, onToggleSuppressed, loading, busy, initialRule }: Props) {
  const [rule, setRule] = useState(initialRule)
  const [limit, setLimit] = useState(100)
  const summary = correlations?.summary
  const rows = (correlations?.findings ?? []).filter(f => rule === 'ALL' || f.rule_id === rule)

  return (
    <>
      <div className="page-heading">
        <h1>Correlations</h1>
        {correlations && <span className="muted">{count(correlations.rules_evaluated.length)} rules evaluated</span>}
      </div>
      <section className="panel overflow-hidden">
        <div className="toolbar">
          <div className="dispositions">
            <span className="attack"><ShieldAlert size={17} />Active <b>{count(summary?.active_count)}</b></span>
            <button role="switch" className="toggle" aria-label="Include suppressed"
              aria-checked={includeSuppressed} disabled={!correlations || busy}
              onClick={() => { setLimit(100); onToggleSuppressed(!includeSuppressed) }}>
              <span className="switch" /> Include suppressed <b>{count(summary?.suppressed_count)}</b>
              {loading && <LoaderCircle size={16} className="animate-spin" />}
            </button>
          </div>
          <select aria-label="Filter by rule" value={rule} className="ml-auto"
            onChange={e => { setRule(e.target.value); setLimit(100) }}>
            <option value="ALL">All rules</option>
            {correlations?.rules_evaluated.map(id => <option key={id} value={id}>{ruleName(id)}</option>)}
          </select>
        </div>
        {!correlations ? <Empty /> : !rows.length ? <Empty title="No matching findings"
          detail="Change the rule filter or include suppressed noise." /> : null}
        {rows.slice(0, limit).map(f => (
          <details key={f.finding_id} className="finding" data-disposition={f.disposition}>
            <summary>
              <ChevronRight size={16} />
              <span className="severity" data-level={f.level.toLowerCase()}>{f.level}</span>
              <div className="min-w-0">
                <h3 title={f.title}>{findingName(f)}</h3>
                <div className="tags">
                  <b>{f.disposition}</b>
                  {f.mitre.map(t => <code key={t}>{t}</code>)}
                </div>
                {f.suppression && <p>{f.suppression.policy_id} · {f.suppression.reason}</p>}
              </div>
              <div className="stamp">
                <code>{formatUtc(f.first_seen_ms)}</code>
                <div>{count(f.evidence_refs.length)} evidence reference{f.evidence_refs.length === 1 ? '' : 's'}</div>
              </div>
            </summary>
            <div className="finding-detail">
              <p>{f.summary}</p>
              <code>Rule · {f.rule_id} / Finding · {f.finding_id} / Claim · {f.claim_key}</code>
              {f.evidence_refs.map((ref, i) => <div key={i}>
                <b>{ref.role}</b> · {ref.locator_kind} {ref.ordinal} · offset {ref.byte_offset} · {count(ref.byte_length)} B
                <code>Event ID · {ref.event_id} / Source · {ref.source_file_id}</code>
                <code>SHA-256 · {ref.sha256}</code>
              </div>)}
            </div>
          </details>
        ))}
        {rows.length > limit && <button className="btn m-4" onClick={() => setLimit(limit + 100)}>
          Show more · {count(limit)} of {count(rows.length)}
        </button>}
      </section>
    </>
  )
}
