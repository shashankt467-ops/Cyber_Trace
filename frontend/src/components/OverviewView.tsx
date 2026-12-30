import {
  Activity, ArrowRight, ArrowUpRight, AudioLines, CircleDashed, Database,
  EyeOff, GitBranch, Link2, ShieldAlert, ShieldCheck, TriangleAlert, Upload, ChartNoAxesColumn, Logs, Search,
} from 'lucide-react'
import { exploreLogs, formatUtc, IntegrityError, shortHash } from '../api'
import type { CorrelationsResponse, GapsResponse, GraphResponse, LogResults, ManifestResponse, NavTab, OpenCustody, VerifyResponse } from '../types'
import CaseArtwork from './CaseArtwork'
import { count, gapLabel, gapName, ruleName } from './Display'
import { useEffect, useState, type PointerEvent } from 'react'

function tilt(event: PointerEvent<HTMLButtonElement>) {
  if (event.pointerType !== 'mouse') return
  const card = event.currentTarget
  const box = card.getBoundingClientRect()
  const x = (event.clientX - box.left) / box.width - .5
  const y = (event.clientY - box.top) / box.height - .5
  card.style.setProperty('--pitch', -y * 7 + 'deg')
  card.style.setProperty('--yaw', x * 7 + 'deg')
}

interface Props {
  preview: boolean
  caseId: string
  token: string
  onIntegrityError: (code: string) => void
  raw?: number
  openCustody: OpenCustody | null
  onUpload: () => void
  connected: boolean
  manifest: ManifestResponse | null
  verifyResult: VerifyResponse | null
  gaps: GapsResponse | null
  correlations: CorrelationsResponse | null
  graph: GraphResponse | null
  onNavigate: (tab: NavTab, filter?: string, suppressed?: boolean) => void
  onVerify: () => void
  verifying: boolean
  busy: boolean
}

function EventVolume({ caseId, token, onIntegrityError, onNavigate }: Pick<Props, 'caseId' | 'token' | 'onIntegrityError' | 'onNavigate'>) {
  const [result, setResult] = useState<LogResults>()
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    const controller = new AbortController()
    exploreLogs(caseId, token, {
      text: '', host: '', code: '', class_uid: null, from_ms: null, to_ms: null,
      review_only: false, offset: 0, limit: 1,
    }, controller.signal).then(r => {
      if (!controller.signal.aborted) setResult(r)
    }).catch(err => {
      if (controller.signal.aborted) return
      if (err instanceof IntegrityError) onIntegrityError(err.code)
      else setFailed(true)
    })
    return () => controller.abort()
  }, [caseId, token, onIntegrityError])

  const hist = result?.histogram
  const peak = hist ? Math.max(1, ...hist.counts) : 1
  const start = hist?.start ?? 0
  const end = hist?.end ?? 0
  const width = hist ? Math.floor((end - start) / hist.counts.length) + 1 : 0
  const label = (time: number) => formatUtc(time).slice(5, 16)
  return (
    <button className="panel case-volume" onClick={() => onNavigate('explorer')} aria-label="Open event volume in Log Explorer">
      <div className="panel-title">
        <ChartNoAxesColumn size={18} /><h2>Event volume</h2>
        {result && <span className="ml-auto">{count(result.review_count)} first seen</span>}
        <ArrowUpRight size={15} />
      </div>
      {hist?.timed ? <>
        <div className="volume-chart">
          {hist.counts.map((n, i) => <span key={i} title={`${formatUtc(start + i * width)} · ${count(n)} events`}>
            <i style={{ height: n ? Math.max(6, n / peak * 100) + '%' : 0 }} /></span>)}
        </div>
        <div className="volume-axis"><span>{label(start)}</span><span>UTC</span><span>{label(end)}</span></div>
      </> : <p className="muted">{failed ? 'Chart unavailable' : !result ? 'Reading records…' : 'No timed events'}</p>}
    </button>
  )
}

// Decorative symbols only. Quantitative marks live in the two charts.
function Motif({ kind }: { kind: string }) {
  return (
    <svg className="motif" aria-hidden="true" viewBox="0 0 120 100" fill="none" stroke="currentColor">
      {kind === 'attack' && <g transform="translate(64 50)">
        {[13, 26, 39].map(r => <circle key={r} r={r} opacity=".55" />)}
        <circle r="46" strokeDasharray="1 5" strokeWidth="3" opacity=".55" />
        <path d="M-43 0H43M0-43V43" opacity=".5" />
        <path d="M0 0V-39A39 39 0 0 1 32-22Z" fill="currentColor" fillOpacity=".18" stroke="none" />
        <path d="M0 0L35-24" strokeWidth="1.7" />
        <g fill="currentColor"><circle cx="-17" cy="-10" r="2.2" /><circle cx="9" cy="21" r="2" /><circle cx="23" cy="-16" r="3" /></g>
      </g>}
      {kind === 'blind' && <>
        <path d="M10 50h12l6-14 8 32 7-18h9m28 0h6l5-21 8 33 5-12h14" strokeWidth="2" strokeLinejoin="round" />
        <path d="M52 14v72M80 14v72M52 50h28" strokeDasharray="4 4" opacity=".9" />
        <path d="M52 14H80V86H52Z" stroke="none" fill="currentColor" fillOpacity=".09" />
        <circle cx="52" cy="50" r="3" fill="currentColor" /><circle cx="80" cy="50" r="3" fill="currentColor" />
      </>}
      {kind === 'raw' && [0, 14, 28].map(y => (
        <path key={y} transform={`translate(0 ${y})`} d="M18 35 64 13 110 35 64 57Z"
          strokeWidth="1.6" fill="currentColor" fillOpacity=".09" />
      ))}
      {kind === 'noise' && Array.from({ length: 9 }, (_, i) =>
        <path key={i} d={`M5 ${32+i*4} C40 ${-15+i*9}, 64 ${116-i*5}, 115 ${38+i*3}`} />)}
    </svg>
  )
}

function SignalBar({ raw, active, suppressed }: { raw?: number; active?: number; suppressed?: number }) {
  // Findings can cite multiple raw records. Only findings share a denominator.
  const total = active == null || suppressed == null ? undefined : active + suppressed
  const rate = total && suppressed != null
    ? (suppressed / total * 100).toLocaleString('en-US', { maximumFractionDigits: 2 }) : null
  return (
    <section className="panel signal">
      <div className="panel-title">
        <Activity size={18} /><h2>Signal to noise</h2>
        <span className="ml-auto muted text-xs">{rate ? `${rate}% of findings suppressed` :
          total === 0 ? 'No rule matches' : 'Awaiting case data'}</span>
      </div>
      <div className="signal-body">
        <div className="raw-volume"><i className="dot raw" />Raw events <b>{count(raw)}</b></div>
        <ArrowRight size={17} className="signal-arrow" />
        <div className="min-w-0">
          <div className="track" aria-hidden="true">
            {!!suppressed && <span style={{ flex: suppressed }} />}
            {!!active && <span className="active-segment" style={{ flex: active }} />}
          </div>
          <div className="signal-key">
            <span><i className="dot noise" />Suppressed noise <b>{count(suppressed)}</b></span>
            <span><i className="dot attack" />Active findings <b>{count(active)}</b></span>
          </div>
        </div>
      </div>
    </section>
  )
}

export default function OverviewView({
  raw, connected, manifest, openCustody, onUpload, verifyResult, gaps, correlations, graph, onNavigate, onVerify, verifying, busy,
  caseId, token, onIntegrityError, preview,
}: Props) {
  const active = correlations?.summary.active_count
  const suppressed = correlations?.summary.suppressed_count
  const rules = Object.entries(correlations?.summary.by_rule_active ?? {}).sort((a, b) => b[1] - a[1])
  const kinds = Object.entries(gaps?.summary.by_kind ?? {})
  const restarts = gaps?.diagnostics.benign_restarts ?? []
  const head = verifyResult?.checkpoint ?? verifyResult?.checked_through ?? manifest?.checkpoint ?? openCustody?.audit_chain_head
  const jump = gaps?.gaps.find(g => g.kind === 'CLOCK_JUMP')
  const files = manifest?.manifest.files
  const cards = [
    { kind: 'attack', label: 'Active findings', icon: ShieldAlert, value: active, to: 'correlations',
      note: connected ? `${count(rules.length)} matching rule${rules.length === 1 ? '' : 's'}` : 'Correlation rule matches' },
    { kind: 'blind', label: 'Blind spots', icon: TriangleAlert, value: gaps?.summary.total, to: 'timeline',
      note: jump ? gapLabel(jump) : kinds.length ? gapName(kinds[0][0]) : 'No gaps detected' },
    { kind: 'raw', label: 'Raw events', icon: Database, value: raw, to: 'explorer',
      note: files ? `${count(files.length)} sealed source file${files.length === 1 ? '' : 's'}` :
        openCustody ? `${count(openCustody.source_file_count)} source file${openCustody.source_file_count === 1 ? '' : 's'}` : 'Source records' },
    { kind: 'noise', label: 'Suppressed noise', icon: EyeOff, value: suppressed, to: 'correlations',
      note: 'Routine rule matches' },
  ] as const

  return (
    <div className="overview">
      <header className="case-hero">
        <CaseArtwork />
        <div className="case-intro">
          <h1>Case overview</h1>
          {graph ? <p>{count(graph.summary.node_count)} graph nodes <i /> {count(graph.summary.edge_count)} connections
            <i /> {count(correlations?.rules_evaluated.length)} rules evaluated</p> :
            <p>Load a case to inspect activity and trace evidence.</p>}
          <div className="case-links">
            <button className="btn primary" onClick={() => onNavigate('graph')}>
              <GitBranch size={16} />Attack graph<ArrowUpRight size={15} />
            </button>
            <button className="btn" onClick={() => onNavigate('explorer')}><Search size={16} />Explore logs</button>
          </div>
        </div>
      </header>
      <div className="metrics">
        {cards.map(({ kind, label, value, icon: Icon, note, to }) => (
          <button key={kind} className={`metric ${kind}`} onPointerMove={tilt}
            onClick={() => onNavigate(to, 'ALL', kind === 'noise')}>
            <Motif kind={kind} />
            <div className="metric-name"><span><Icon size={17} /></span>{label}<ArrowUpRight className="ml-auto" size={15} /></div>
            <div className="metric-value">{count(value)}</div>
            <div className="metric-note">{note}</div>
          </button>
        ))}
      </div>

      <div className="case-charts">
        <SignalBar raw={raw} active={active} suppressed={suppressed} />
        {connected && <EventVolume {...{ caseId, token, onIntegrityError, onNavigate }} />}
      </div>

      <div className="breakdowns">
        <section className="panel">
          <div className="panel-title">
            <ShieldAlert size={17} className="attack" /><h2>Findings by rule</h2>
            <button className="icon-button ml-auto" onClick={() => onNavigate('correlations')} aria-label="View correlations"><ArrowUpRight size={17} /></button>
          </div>
          <div className="panel-rows">
            {rules.map(([id, n]) => (
              <button key={id} className="breakdown-row" title={id} onClick={() => onNavigate('correlations', id, false)}>
                <span>{ruleName(id)}</span><b className="attack">{count(n)}</b>
              </button>
            ))}
            {!rules.length && <div className="waiting"><AudioLines />{connected ? 'No active findings' : 'Awaiting correlation results'}</div>}
          </div>
        </section>
        <section className="panel">
          <div className="panel-title">
            <TriangleAlert size={17} className="blind" /><h2>Blind spots by type</h2>
            <button className="icon-button ml-auto" onClick={() => onNavigate('timeline')} aria-label="View timeline"><ArrowUpRight size={17} /></button>
          </div>
          <div className="panel-rows">
            {kinds.map(([kind, n]) => (
              <button key={kind} className="breakdown-row" onClick={() => onNavigate('timeline', kind)}>
                <span title={kind}>{kind === 'CLOCK_JUMP' && jump && n === 1 ? gapLabel(jump) : gapName(kind)}</span>
                <b className="blind">{count(n)}</b>
              </button>
            ))}
            {!kinds.length && <div className="waiting"><CircleDashed />{connected ? 'No blind spots detected' : 'Awaiting gap analysis'}</div>}
            {!!restarts.length && <p className="restart">{count(restarts.length)} benign restart{restarts.length === 1 ? '' : 's'}
              {restarts.length === 1 && ` · ${restarts[0].restart_delta_ms / 1000}s`}</p>}
          </div>
        </section>
        <section className="panel custody" data-verified={verifyResult?.status === 'PASS'}>
          <div className="panel-title"><Link2 size={18} /><h2>Chain of custody</h2></div>
          <dl>
            <div><dt>Bundle SHA-256</dt><dd title={manifest?.bundle_sha256}>{openCustody ? 'Pending seal' : shortHash(manifest?.bundle_sha256, 9)}</dd></div>
            <div><dt>Audit head</dt><dd title={head?.entry_hash}>{head ? `#${head.seq} · ${shortHash(head.entry_hash, 6)}` : '—'}</dd></div>
            {openCustody ? <div><dt>Source files</dt><dd>{count(openCustody.source_file_count)}</dd></div> :
              <div><dt>Checkpoint</dt><dd>{verifyResult?.checkpoint_status ?? '—'}</dd></div>}
          </dl>
          {preview && connected ? <button className="btn" onClick={() => onNavigate('report')}>
            <Logs size={16} />View report<ArrowRight size={15} />
          </button> : openCustody ? <button className="btn" onClick={onUpload} disabled={busy}>
            <Upload size={16} />Upload evidence
          </button> : <button className="btn" onClick={onVerify} disabled={!connected || busy}>
            <ShieldCheck size={17} />{verifying ? 'Verifying…' : 'Verify custody'}
          </button>}
        </section>
      </div>
    </div>
  )
}
