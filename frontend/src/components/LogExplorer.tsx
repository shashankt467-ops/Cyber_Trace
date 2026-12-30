import { useEffect, useRef, useState } from 'react'
import { ChevronLeft, ChevronRight, Fingerprint, ListFilter, Radar, Search, X } from 'lucide-react'
import { ApiError, exploreLogs, formatUtc, inspectLog, IntegrityError } from '../api'
import type { LogResults, LogRow } from '../types'
import { count, Empty, EvidenceValue } from './Display'
import './LogExplorer.css'

interface Props {
  caseId: string
  token: string
  connected: boolean
  onIntegrityError: (code: string) => void
}

const domains: Record<number, string> = { 3002: 'Login', 1007: 'Process', 4001: 'Network', 1001: 'File', 0: 'Other' }
const features: Record<number, string> = {
  3002: 'Successful login source for this account', 1007: 'Program name',
  4001: 'Destination IP', 1001: 'File extension',
}
const behaviors = [
  'failed_login', 'successful_login', 'other_login', 'interpreter_start', 'process_start',
  'file_write', 'file_read', 'file_delete', 'other_file', 'inbound_connection', 'outbound_connection',
  'other_connection', 'service_stop', 'service_start', 'audit_change', 'clock_change', 'other',
]
const initial = { text: '', host: '', code: '', domain: '', start: '', end: '', account: '', behavior: '' }
const pageSize = 50
const toUtc = (value: string) => value ? Date.parse(value + 'Z') : null

function explain(err: unknown) {
  if (err instanceof ApiError) {
    if (err.status === 404) return 'Resource unavailable. Check the case ID and restart the updated backend.'
    return `Request failed (${err.status}) · ${err.code}`
  }
  return 'Unable to retrieve the evidence. Check the local connection and retry.'
}

function Volume({ histogram, total }: { histogram: LogResults['histogram']; total: number }) {
  const { counts, start, end, timed } = histogram
  const peak = Math.max(...counts, 1)
  const interval = start != null && end != null ? Math.floor((end - start) / counts.length) + 1 : 0
  return <div className="log-volume">
    <div className="flex items-center gap-2">
      <span className="eyebrow">Event volume · UTC</span>
      <span className="ml-auto muted">{count(timed)} timed · {count(total - timed)} undated</span>
    </div>
    {timed > 0 && start != null && end != null && <>
      <div className="log-bars" aria-label="Events by time interval">
        {counts.map((n, i) => <span key={i} title={`${formatUtc(start + i * interval)} · ${count(n)} events`}>
          <i style={{ height: n ? Math.max(n / peak * 100, 6) + '%' : 0 }} />
        </span>)}
      </div>
      <div className="flex justify-between muted gap-2"><code>{formatUtc(start)}</code><code>{formatUtc(end)}</code></div>
    </>}
  </div>
}

type DetailProps = Pick<Props, 'token' | 'onIntegrityError'> & {
  row: LogRow
  close: () => void
  pivot: (host: string) => void
}

function Inspector({ token, row, close, pivot, onIntegrityError }: DetailProps) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [detail, setDetail] = useState<Awaited<ReturnType<typeof inspectLog>>>()
  const [error, setError] = useState('')
  useEffect(() => {
    const modal = dialog.current!
    modal.showModal()
    const controller = new AbortController()
    inspectLog(row, token, controller.signal).then(data => {
      if (!controller.signal.aborted) setDetail(data)
    }).catch(err => {
      if (controller.signal.aborted) return
      if (err instanceof IntegrityError) onIntegrityError(err.code)
      else setError(explain(err))
    })
    return () => { controller.abort(); modal.close() }
  }, [token, row, onIntegrityError])

  return <dialog ref={dialog} className="log-drawer" aria-label="Record inspector"
    onCancel={close} onClick={e => { if (e.target === e.currentTarget) close() }}>
    <div className="log-drawer-body">
      <div className="flex items-center gap-3">
        <Fingerprint className="raw" size={22} />
        <h2>Record inspector</h2>
        <button className="icon-button ml-auto" onClick={close} aria-label="Close inspector"><X size={18} /></button>
      </div>
      <div>
        <strong>{domains[row.class_uid] ?? 'Other'} · {row.host ?? 'Unknown host'}</strong>
        <code className="block muted">{formatUtc(row.time)}</code>
      </div>
      {row.observed && <div className="log-review">
        <strong>{features[row.class_uid]} first seen · {row.observed}</strong>
        <p>Absent from {count(row.prior_count)} comparable earlier records. Check for approved changes and surrounding activity.</p>
      </div>}
      {error ? <p role="alert">{error}</p> : !detail ? <p role="status">Checking record hash…</p> : <>
        <div>
          <span className="raw">SHA-256 matches · </span>{String(detail.event.original_name)}
          <p className="muted">{row.parser} · Record {count(row.ordinal)} · Offset {count(row.byte_offset)} · {count(row.byte_length)} bytes</p>
        </div>
        <EvidenceValue label="Event ID" value={row.event_id} />
        <EvidenceValue label="Record SHA-256" value={row.sha256} />
        {row.host && <button className="btn" onClick={() => pivot(row.host!)}>
          <ListFilter size={15} />View all events on this host
        </button>}
        <section>
          <h3>Raw record{detail.binary && ' · EVTX hex'}{detail.truncated && ' · Preview truncated'}</h3>
          <pre>{detail.raw}</pre>
        </section>
        <section>
          <h3>Normalized event and provenance</h3>
          <pre>{JSON.stringify(detail.event, null, 2)}</pre>
        </section>
      </>}
    </div>
  </dialog>
}

export default function LogExplorer(props: Props) {
  return <>
    <div className="page-heading">
      <h1>Log Explorer</h1>
    </div>
    {props.connected ? <SearchPanel {...props} /> : <section className="panel"><Empty /></section>}
  </>
}

function SearchPanel({ caseId, token, onIntegrityError }: Props) {
  const [draft, setDraft] = useState(initial)
  const [expanded, setExpanded] = useState(false)
  const [query, setQuery] = useState({ fields: initial, review: false, offset: 0 })
  const [data, setData] = useState<LogResults>()
  const [error, setError] = useState('')
  const [selected, select] = useState<LogRow>()
  const [rangeError, setRangeError] = useState(false)
  const { fields, review, offset } = query
  const applied = [fields.host, fields.code, fields.account, fields.behavior, fields.start, fields.end].filter(Boolean).length
  const total = data ? (review ? data.review_count : data.total) : 0
  const results = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const controller = new AbortController()
    setData(undefined)
    setError('')
    exploreLogs(caseId, token, {
      text: fields.text, host: fields.host, code: fields.code,
      account: fields.account.trim() || undefined, behavior: fields.behavior || undefined,
      class_uid: fields.domain ? Number(fields.domain) : null,
      from_ms: toUtc(fields.start), to_ms: toUtc(fields.end),
      review_only: review, limit: pageSize, offset,
    }, controller.signal).then(result => {
      if (!controller.signal.aborted) {
        setData(result)
        if (results.current) results.current.scrollTop = 0
      }
    }).catch(err => {
      if (controller.signal.aborted) return
      if (err instanceof IntegrityError) onIntegrityError(err.code)
      else setError(explain(err))
    })
    return () => controller.abort()
  }, [query, fields, review, offset, caseId, token, onIntegrityError])

  function apply(next = draft, only = review) {
    if (next.start && next.end && toUtc(next.start)! >= toUtc(next.end)!) {
      setExpanded(true)
      setRangeError(true)
      return
    }
    setRangeError(false)
    setDraft(next)
    setQuery({ fields: next, review: only, offset: 0 })
    select(undefined)
  }

  return <section className="panel logs">
    <form onSubmit={e => { e.preventDefault(); apply() }}>
      <div className="log-search">
        <label className="field flex-1 min-w-0">
          <Search size={16} />
          <input aria-label="Search normalized fields" placeholder="Search account, IP, filename, hash or message…"
            maxLength={256} value={draft.text} onChange={e => setDraft({ ...draft, text: e.target.value })} />
        </label>
        <select aria-label="Event domain" value={draft.domain} onChange={e => setDraft({ ...draft, domain: e.target.value })}>
          <option value="">All domains</option>
          {Object.entries(domains).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select>
        <button className="btn" type="button" aria-expanded={expanded} aria-controls="log-filters"
          onClick={() => setExpanded(!expanded)}>
          <ListFilter size={15}/>Filters{applied > 0 && ' (' + applied + ')'}
        </button>
        <button className="btn primary" type="submit">Search</button>
        <button className="btn" type="button" onClick={() => apply(initial, false)}>Reset</button>
      </div>
      <div id="log-filters" className="log-search log-filters" hidden={!expanded}>
        <label className="field"><input aria-label="Exact account" placeholder="Exact account"
          maxLength={256} value={draft.account} onChange={e => setDraft({ ...draft, account: e.target.value })} /></label>
        <select aria-label="Behavior" value={draft.behavior} onChange={e => setDraft({ ...draft, behavior: e.target.value })}>
          <option value="">All behaviors</option>
          {behaviors.map(value => <option key={value} value={value}>
            {value[0].toUpperCase() + value.slice(1).replaceAll('_', ' ')}
          </option>)}
        </select>
        <label className="field"><input aria-label="Exact host" placeholder="Exact host"
          maxLength={256} value={draft.host} onChange={e => setDraft({ ...draft, host: e.target.value })} /></label>
        <label className="field"><input aria-label="Event code" placeholder="Event code"
          maxLength={64} value={draft.code} onChange={e => setDraft({ ...draft, code: e.target.value })} /></label>
        {(['start', 'end'] as const).map(key => <label key={key} className="field">
          <span className="muted">{key === 'start' ? 'From' : 'Before'} UTC</span>
          <input type="datetime-local" step="1" value={draft[key]}
            onChange={e => setDraft({ ...draft, [key]: e.target.value })} />
        </label>)}
      </div>
      {rangeError && <p role="alert" className="blind mt-2">Choose an end time after the start.</p>}
    </form>
    <div className="log-actions">
      <button aria-pressed={!review} onClick={() => apply(draft, false)}>All events <b>{count(data?.total)}</b></button>
      <button aria-pressed={review} onClick={() => apply(draft, true)}><Radar size={16}/>First seen <b>{count(data?.review_count)}</b></button>
    </div>
    {error ? <div className="alert" role="alert">{error}</div> : !data ? <p className="p-5" role="status">Searching case…</p> : <>
      {review && <div className="log-review">
        <strong>First seen · Review only</strong>
        <p>New values after at least {data.min_history} comparable records. These leads stay out of reports.</p>
      </div>}
      <Volume histogram={data.histogram} total={total} />
      {!data.rows.length ? <Empty title={review ? 'No first-seen leads in this selection' : 'No matching records'}
        detail={review ? 'Limited history or missing timestamps can prevent comparison.' : 'Try a shorter search or reset the filters.'} /> :
        <div className="log-results" ref={results}>
          <div className="log-line eyebrow">
            <span>Time · UTC</span><span>Domain</span><span>Code</span><span>Host</span><span>Account</span><span>Activity</span><span />
          </div>
          {data.rows.map(row => <button className="log-line" key={row.event_id} onClick={() => select(row)}>
            <code>{formatUtc(row.time).replace(' UTC', '')}</code>
            <span className="raw">{domains[row.class_uid] ?? 'Other'}</span>
            <span>{row.code ?? '—'}</span>
            <span title={row.host ?? ''}>{row.host ?? '—'}</span>
            <span title={row.account ?? ''}>{row.account ?? '—'}</span>
            <span title={row.activity ?? ''}>{row.observed && <Radar className="blind inline mr-2" size={15} aria-label="First seen" />}
              {row.activity || row.parser}
            </span>
            <ChevronRight className="muted" size={15} />
          </button>)}
        </div>}
      {total > 0 && <div className="log-pagination">
        <span className="muted" role="status">{count(offset + 1)}–{count(offset + data.rows.length)} of {count(total)}</span>
        <button className="icon-button" aria-label="Previous page" disabled={offset === 0}
          onClick={() => setQuery({ ...query, offset: offset - pageSize })}><ChevronLeft size={18} /></button>
        <button className="icon-button" aria-label="Next page" disabled={offset + pageSize >= total}
          onClick={() => setQuery({ ...query, offset: offset + pageSize })}><ChevronRight size={18} /></button>
      </div>}
    </>}
    {selected && <Inspector row={selected} token={token} onIntegrityError={onIntegrityError}
      close={() => select(undefined)} pivot={host => apply({ ...initial, host }, false)} />}
  </section>
}
