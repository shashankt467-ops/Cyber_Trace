import { useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertOctagon, Database, FolderOpen, KeyRound, LoaderCircle, Plug, RefreshCw, Shield,
  ShieldAlert, ShieldCheck, X,
} from 'lucide-react'
import { count, Empty } from './components/Display'
import Navigation, { destinations } from './components/Navigation'
import {
  ApiError,
  IntegrityError,
  fetchCorrelations,
  fetchDashboard,
  uploadEvidence,
  verifyCase,
} from './api'
import AttackGraphView from './components/AttackGraphView'
import CorrelationsView from './components/CorrelationsView'
import OverviewView from './components/OverviewView'
import EvidenceUpload from './components/EvidenceUpload'
import LogExplorer from './components/LogExplorer'
import ReportExportView from './components/ReportExportView'
import TimelineGapsView from './components/TimelineGapsView'
import type {
  CorrelationsResponse,
  GapsResponse,
  GraphResponse,
  ImportReceipt,
  ManifestResponse,
  NavTab,
  OpenCustody,
  VerifyResponse,
} from './types'

function currentTab(): NavTab {
  return destinations.find(item => location.hash === '#' + item.id)?.id ?? 'overview'
}

export default function App() {
  const [editToken, setEditToken] = useState(false)
  const isPreview = location.port === '18129'
  const [tab, setTab] = useState<NavTab>(currentTab)
  const [caseId, setCaseId] = useState<string>(() => sessionStorage.getItem('ct_case_id') || 'default')
  const [token, setToken] = useState<string>(() => sessionStorage.getItem('ct_token') || '')
  const [includeSuppressed, setIncludeSuppressed] = useState<boolean>(false)
  const [initialFilter, setInitialFilter] = useState('ALL')

  useEffect(() => {
    const changeTab = () => {
      setInitialFilter('ALL')
      setTab(currentTab())
    }
    window.addEventListener('hashchange', changeTab)
    return () => window.removeEventListener('hashchange', changeTab)
  }, [])

  const [manifest, setManifest] = useState<ManifestResponse | null>(null)
  const [openCustody, setOpenCustody] = useState<OpenCustody | null>(null)
  const [uploading, setUploading] = useState(false)
  const [uploadOpen, setUploadOpen] = useState(false)
  const [receipt, setReceipt] = useState<ImportReceipt | null>(null)
  const [verifyResult, setVerifyResult] = useState<VerifyResponse | null>(null)
  const [gaps, setGaps] = useState<GapsResponse | null>(null)
  const [correlations, setCorrelations] = useState<CorrelationsResponse | null>(null)
  const [graph, setGraph] = useState<GraphResponse | null>(null)

  const [loading, setLoading] = useState<boolean>(false)
  const [corrLoading, setCorrLoading] = useState<boolean>(false)
  const [verifying, setVerifying] = useState<boolean>(false)
  const [connected, setConnected] = useState<boolean>(false)
  const [integrityFailure, setIntegrityFailure] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    sessionStorage.setItem('ct_case_id', caseId)
  }, [caseId])

  useEffect(() => {
    sessionStorage.setItem('ct_token', token)
  }, [token])

  const clearUntrustedData = useCallback(() => {
    setConnected(false)
    setManifest(null)
    setOpenCustody(null)
    setReceipt(null)
    setUploadOpen(false)
    setVerifyResult(null)
    setGaps(null)
    setCorrelations(null)
    setGraph(null)
  }, [])

  const triggerIntegrityFailure = useCallback(
    (code: string) => {
      clearUntrustedData()
      setIntegrityFailure(code)
      setError(null)
    },
    [clearUntrustedData],
  )

  const loadAll = useCallback(async () => {
    if (!token.trim()) {
      setError('Enter the case access token.')
      return
    }
    clearUntrustedData()
    setLoading(true)
    setError(null)
    setIntegrityFailure(null)
    try {
      const snapshot = await fetchDashboard(caseId.trim() || 'default', token.trim(), includeSuppressed)
      setManifest(snapshot.manifest)
      setOpenCustody(snapshot.open_custody)
      setGaps(snapshot.gaps)
      setCorrelations(snapshot.correlations)
      setGraph(snapshot.graph)
      setConnected(true)
      setEditToken(false)
    } catch (err) {
      setConnected(false)
      if (err instanceof IntegrityError) {
        triggerIntegrityFailure(err.code)
      } else if (err instanceof ApiError) {
        setError(err.status === 401 ? 'Check the access token and try again.' :
          err.status === 404 ? 'Case not found. Check the case ID.' : `Unable to load case (${err.code}).`)
      } else {
        setError('Cannot reach the local CyberTrace server.')
      }
    } finally {
      setLoading(false)
    }
  }, [caseId, token, includeSuppressed, triggerIntegrityFailure, clearUntrustedData])

  // Restore only the existing browser session. A typed token still requires submission.
  const restoreSession = useRef(Boolean(token.trim()))
  useEffect(() => {
    if (!restoreSession.current) return
    restoreSession.current = false
    void loadAll()
  }, [loadAll])

  // Refresh correlations when include_suppressed toggle changes (without reloading everything).
  const handleToggleSuppressed = useCallback(
    async (nextVal: boolean) => {
      if (!connected || integrityFailure) return
      setError(null)
      setCorrLoading(true)
      try {
        const c = await fetchCorrelations(caseId.trim() || 'default', token.trim(), {
          includeSuppressed: nextVal,
        })
        setCorrelations(c)
        setIncludeSuppressed(nextVal)
      } catch (err) {
        if (err instanceof IntegrityError) {
          triggerIntegrityFailure(err.code)
        } else if (err instanceof ApiError) {
          setError(err.status === 401 ? 'Check the access token and try again.' :
          err.status === 404 ? 'Case not found. Check the case ID.' : `Unable to load case (${err.code}).`)
        } else {
          setError('Unable to refresh correlations. The previous filter is still applied.')
        }
      } finally {
        setCorrLoading(false)
      }
    },
    [caseId, token, connected, integrityFailure, triggerIntegrityFailure],
  )

  const handleVerify = useCallback(async () => {
    if (!token.trim()) return
    setVerifying(true)
    setVerifyResult(null)
    setError(null)
    try {
      const res = await verifyCase(token.trim(), manifest?.bundle_sha256)
      setVerifyResult(res)
      if (!res.integrity_ok || res.status === 'FAIL') {
        triggerIntegrityFailure(
          res.mismatches.length ? `INTEGRITY_FAILURE: ${res.mismatches.join(', ')}` : 'INTEGRITY_FAILURE',
        )
      }
    } catch (err) {
      if (err instanceof IntegrityError) {
        triggerIntegrityFailure(err.code)
      } else if (err instanceof ApiError) {
        setError(`Verify error (${err.status}): ${err.code}`)
      } else {
        setError('Unable to reach /verify endpoint.')
      }
    } finally {
      setVerifying(false)
    }
  }, [token, manifest, triggerIntegrityFailure])

  const busy = loading || verifying || corrLoading || uploading
  async function importFiles(files: File[], origin: string) {
    if (busy || !connected || !openCustody) return
    setUploading(true)
    try {
      const result = await uploadEvidence(token.trim(), files, origin)
      await loadAll()
      setReceipt(result)
    } catch (err) {
      if (err instanceof IntegrityError) triggerIntegrityFailure(err.code)
      else throw err
    } finally {
      setUploading(false)
    }
  }

  const raw = verifyResult?.records ?? manifest?.manifest.files.reduce((n, f) => n + f.details.records, 0)
    ?? openCustody?.total_raw_events
  const status = integrityFailure ? 'FAIL' : !connected ? 'NOT CONNECTED'
    : verifyResult?.status ?? (manifest ? 'NOT VERIFIED' : 'UNSEALED')
  const StatusIcon = status === 'PASS' ? ShieldCheck : integrityFailure ? ShieldAlert : Shield

  function navigate(next: NavTab, filter = 'ALL', suppressed?: boolean) {
    setInitialFilter(filter)
    if (next === 'correlations' && suppressed !== undefined && suppressed !== includeSuppressed && !busy) {
      void handleToggleSuppressed(suppressed)
    }
    if (tab !== next) window.history.pushState(null, '', '#' + next)
    setTab(next)
    window.scrollTo(0, 0)
  }

  return (
    <div className="workspace" onPointerMove={e => {
      if (e.pointerType !== 'mouse' || !(e.target instanceof Element)) return
      const surface = e.target.closest<HTMLElement>('nav button,.btn,.metric,.case-hero,.style-chip,.finish-grid button')
      if (!surface) return
      const rect = surface.getBoundingClientRect()
      surface.style.setProperty('--light-x', (e.clientX - rect.left) + 'px')
      surface.style.setProperty('--light-y', (e.clientY - rect.top) + 'px')
    }}>
      <Navigation tab={tab} onNavigate={navigate} gaps={gaps?.summary.total}
        findings={correlations?.summary.active_count} preview={isPreview} />

      <div className="min-w-0">
        <form className="case-bar" onSubmit={e => { e.preventDefault(); if (!busy) void loadAll() }}>
          <label className="case-field">
            <FolderOpen size={17} /> Case ID
            <input aria-label="Case ID" value={caseId} placeholder="default" list="cases"
              disabled={busy} title={caseId} onChange={e => {
                setCaseId(e.target.value)
                clearUntrustedData()
              }} />
            <datalist id="cases">
              <option value="default" />
              {manifest && <option value={manifest.manifest.bundle_id} />}
            </datalist>
          </label>
          <div className="case-stat" role="status">
            Custody
            <span className="status" data-status={status}><StatusIcon size={14} />{status}</span>
          </div>
          <div className="case-stat raw-stat"><Database size={15} />Raw events <strong>{count(raw)}</strong></div>
          <div className="credentials">
            {connected && !editToken ? <button type="button" className="connection" title="Edit bearer token" aria-label="Edit bearer token"
              onClick={() => setEditToken(true)}><i />{isPreview ? 'Read-only demo' : 'Connected'}<KeyRound size={14} /></button> :
            <label className="field">
              <KeyRound size={15} />
              <input type="password" value={token} placeholder="Access token" autoComplete="off"
                disabled={busy} aria-label="Bearer token" onChange={e => {
                  setToken(e.target.value)
                  clearUntrustedData()
                }} />
            </label>}
            <button className="btn primary" type="submit" disabled={busy}
              aria-label={loading ? 'Loading case' : connected ? 'Reload case' : 'Load case'}>
              {loading ? <LoaderCircle size={16} className="animate-spin" /> :
                connected ? <RefreshCw size={15} /> : <Plug size={16} />}
              {loading ? 'Loading…' : connected ? 'Refresh' : 'Load case'}
            </button>
          </div>
        </form>

        <main>
          {integrityFailure ? (
            <div className="alert danger" role="alert">
              <AlertOctagon size={26} />
              <div>
                <h1>Evidence integrity check failed</h1>
                <p>All views are locked. Restore the evidence and reload the case to check it again.</p>
                <code>{integrityFailure}</code>
              </div>
            </div>
          ) : (
            <>
              {error && <div role="alert" className="alert">
                {error}
                <button className="icon-button ml-auto" onClick={() => setError(null)} aria-label="Dismiss"><X size={16} /></button>
              </div>}
              {receipt && <div className="import-result" role="status">
                <details>
                  <summary>Imported {count(receipt.files.reduce((sum, f) => sum + f.records, 0))} records from {count(receipt.files.length)} file(s). View receipt</summary>
                  {receipt.files.map(f => <p key={f.source_file_id}>{f.parser} · {count(f.records)} records · {f.warnings.join(', ')}
                    <code className="block break-all">Source ID {f.source_file_id} · SHA-256 {f.sha256}</code></p>)}
                </details>
                <button className="icon-button" aria-label="Dismiss receipt" onClick={() => setReceipt(null)}><X size={16} /></button>
              </div>}
              {uploadOpen && openCustody && <EvidenceUpload caseId={caseId.trim() || 'default'} busy={uploading}
                onImport={importFiles} close={() => setUploadOpen(false)} />}
              {loading ? <div className="empty" role="status"><LoaderCircle className="animate-spin" />Loading investigation…</div>
                : !connected ? (!error && <Empty title="Open a case" detail="Enter the access token above to load the investigation." />)
                : <>
              {tab === 'overview' && <OverviewView raw={raw} connected={connected} manifest={manifest}
                preview={isPreview} caseId={caseId.trim() || 'default'} token={token.trim()} onIntegrityError={triggerIntegrityFailure}
                openCustody={openCustody} onUpload={() => setUploadOpen(true)}
                verifyResult={verifyResult} gaps={gaps} correlations={correlations} graph={graph}
                onNavigate={navigate} onVerify={handleVerify} verifying={verifying} busy={busy} />}
              {tab === 'explorer' && <LogExplorer connected={connected} caseId={caseId.trim() || 'default'}
                token={token.trim()} onIntegrityError={triggerIntegrityFailure} />}
              {tab === 'graph' && <AttackGraphView key={graph?.case_id ?? ''} graph={graph} gaps={gaps} />}
              {tab === 'timeline' && <TimelineGapsView gaps={gaps} graph={graph} initialKind={initialFilter} />}
              {tab === 'correlations' && (
                <CorrelationsView initialRule={initialFilter} correlations={correlations} includeSuppressed={includeSuppressed}
                  onToggleSuppressed={handleToggleSuppressed} loading={corrLoading} busy={busy} />
              )}
              {tab === 'report' && correlations && gaps && <ReportExportView correlations={correlations} gaps={gaps}
                caseId={caseId.trim() || 'default'} token={token.trim()} onIntegrityError={triggerIntegrityFailure} />}
              </>}
            </>
          )}
        </main>
      </div>
    </div>
  )
}
