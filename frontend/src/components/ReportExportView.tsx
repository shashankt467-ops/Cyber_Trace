import { useState } from 'react'
import { ChevronRight, Download, ShieldAlert, TriangleAlert } from 'lucide-react'
import { downloadReport, formatUtc, IntegrityError } from '../api'
import { count, findingName, gapLabel } from './Display'
import type { CorrelationsResponse, GapsResponse, ReportFormat, EvidenceRef } from '../types'
import './Report.css'

interface Props {
  caseId: string
  token: string
  correlations: CorrelationsResponse
  gaps: GapsResponse
  onIntegrityError: (code: string) => void
}

function citations(text: string, refs: EvidenceRef[]) {
  return <div className="report-detail">
    <p>{text}</p>
    {refs.map((ref, i) => <div key={i}>
      <strong>{ref.role.replaceAll('_', ' ')}</strong>
      <code>Event {ref.event_id}</code>
      <code>SHA-256 {ref.sha256}</code>
    </div>)}
  </div>
}

function timeLabel(ms: number | null) {
  return ms == null ? 'Undated' : formatUtc(ms).slice(0, 19) + ' UTC'
}

export default function ReportExportView({ caseId, token, correlations, gaps, onIntegrityError }: Props) {
  const [format, setFormat] = useState<ReportFormat>('md')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const findings = correlations.findings.filter(f => f.disposition === 'ACTIVE')
  const [limit, setLimit] = useState(25)

  async function handleExport() {
    setBusy(true)
    setError('')
    try {
      await downloadReport(caseId, token, format)
    } catch (err) {
      if (err instanceof IntegrityError) onIntegrityError(err.code)
      else setError('Export failed. Check the case connection and retry.')
    } finally {
      setBusy(false)
    }
  }

  return <>
    <div className="page-heading">
      <h1>Investigation report</h1>
      <div className="flex flex-wrap gap-2">
        <select aria-label="Report format" value={format} disabled={busy}
          onChange={e => setFormat(e.target.value as ReportFormat)}>
          <option value="md">Markdown</option>
          <option value="json">JSON</option>
          <option value="csv">CSV</option>
        </select>
        <button className="btn primary" onClick={handleExport} disabled={busy}>
          <Download size={16} />{busy ? 'Preparing…' : 'Export report'}
        </button>
      </div>
    </div>
    {error && <div className="alert" role="alert">{error}</div>}
    <div className="report-preview">
      <section className="panel">
        <div className="panel-title attack"><ShieldAlert size={18}/><h2>Active findings</h2>
          <b>{count(findings.length)}</b></div>
        {findings.slice(0, limit).map(f => <details key={f.finding_id}>
          <summary>
            <ChevronRight size={16}/>
            <div>
              <h3 title={f.title}>{findingName(f)}</h3>
              <span>{timeLabel(f.first_seen_ms)} · {count(f.evidence_refs.length)} {f.evidence_refs.length === 1 ? 'record' : 'records'}</span>
            </div>
            <span className="severity" data-level={f.level.toLowerCase()}>{f.level}</span>
          </summary>
          {citations(f.summary, f.evidence_refs)}
        </details>)}
        {!findings.length && <p className="p-5 muted">No active findings</p>}
      </section>
      <section className="panel">
        <div className="panel-title blind"><TriangleAlert size={18}/><h2>Blind spots</h2>
          <b>{count(gaps.summary.total)}</b></div>
        {gaps.gaps.slice(0, limit).map(g => <details key={g.gap_id}>
          <summary>
            <ChevronRight size={16}/>
            <div>
              <h3>{gapLabel(g)}</h3>
              <span>{timeLabel(g.start_ms)}{g.host && ' · ' + g.host}</span>
            </div>
          </summary>
          {citations(g.explanation, g.evidence_refs)}
        </details>)}
        {!gaps.gaps.length && <p className="p-5 muted">No blind spots detected</p>}
      </section>
    </div>
    {Math.max(gaps.gaps.length, findings.length) > limit &&
      <button className="btn mt-4" onClick={() => setLimit(limit + 25)}>Show more</button>}
  </>
}
