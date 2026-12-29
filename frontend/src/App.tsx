import { useCallback, useEffect, useState } from 'react'
import {
  Clock,
  FileDown,
  GitBranch,
  KeyRound,
  LayoutDashboard,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
  AlertOctagon,
} from 'lucide-react'
import {
  ApiError,
  IntegrityError,
  fetchCorrelations,
  fetchGaps,
  fetchGraph,
  fetchManifest,
  verifyCase,
} from './api'
import AttackGraphView from './components/AttackGraphView'
import CorrelationsView from './components/CorrelationsView'
import OverviewView from './components/OverviewView'
import ReportExportView from './components/ReportExportView'
import TimelineGapsView from './components/TimelineGapsView'
import type {
  CorrelationsResponse,
  GapsResponse,
  GraphResponse,
  ManifestResponse,
  NavTab,
  VerifyResponse,
} from './types'

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview / Custody', icon: LayoutDashboard },
  { id: 'graph', label: 'Attack Graph', icon: GitBranch },
  { id: 'timeline', label: 'Timeline & Gaps', icon: Clock },
  { id: 'correlations', label: 'Correlations', icon: ShieldAlert },
  { id: 'report', label: 'Export Report', icon: FileDown },
]

export default function App() {
  const [tab, setTab] = useState<NavTab>('overview')
  const [caseId, setCaseId] = useState<string>(() => sessionStorage.getItem('ct_case_id') || 'default')
  const [token, setToken] = useState<string>(() => sessionStorage.getItem('ct_token') || '')
  const [includeSuppressed, setIncludeSuppressed] = useState<boolean>(false)

  const [manifest, setManifest] = useState<ManifestResponse | null>(null)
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
      setError('Enter your CYBERTRACE_TOKEN bearer token above to connect to http://127.0.0.1:8000.')
      return
    }
    setLoading(true)
    setError(null)
    setIntegrityFailure(null)
    try {
      const [m, g, c, gr] = await Promise.all([
        fetchManifest(token.trim()),
        fetchGaps(caseId.trim() || 'default', token.trim()),
        fetchCorrelations(caseId.trim() || 'default', token.trim(), { includeSuppressed }),
        fetchGraph(caseId.trim() || 'default', token.trim(), false),
      ])
      setManifest(m)
      setGaps(g)
      setCorrelations(c)
      setGraph(gr)
      setConnected(true)
    } catch (err) {
      setConnected(false)
      if (err instanceof IntegrityError) {
        triggerIntegrityFailure(err.code)
      } else if (err instanceof ApiError) {
        setError(`API error (${err.status}): ${err.code}`)
      } else {
        setError('Unable to reach local CyberTrace FastAPI backend at http://127.0.0.1:8000.')
      }
    } finally {
      setLoading(false)
    }
  }, [caseId, token, includeSuppressed, triggerIntegrityFailure])

  // Refresh correlations when include_suppressed toggle changes (without reloading everything).
  const handleToggleSuppressed = useCallback(
    async (nextVal: boolean) => {
      setIncludeSuppressed(nextVal)
      if (!token.trim() || integrityFailure) return
      setCorrLoading(true)
      try {
        const c = await fetchCorrelations(caseId.trim() || 'default', token.trim(), {
          includeSuppressed: nextVal,
        })
        setCorrelations(c)
      } catch (err) {
        if (err instanceof IntegrityError) {
          triggerIntegrityFailure(err.code)
        } else if (err instanceof ApiError) {
          setError(`API error (${err.status}): ${err.code}`)
        }
      } finally {
        setCorrLoading(false)
      }
    },
    [caseId, token, integrityFailure, triggerIntegrityFailure],
  )

  const handleVerify = useCallback(async () => {
    if (!token.trim()) return
    setVerifying(true)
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

  const bundleId = manifest?.manifest.bundle_id

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-slate-800 bg-slate-950/90">
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-5 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-slate-100">CyberTrace</div>
            <div className="text-[10px] font-medium uppercase tracking-widest text-slate-500">
              Phase 2 Forensics
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
            const active = tab === id
            return (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-left text-xs font-medium transition ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-500/30'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {label}
              </button>
            )
          })}
        </nav>

        <div className="border-t border-slate-800 p-4 text-[11px] text-slate-500">
          <div className="flex items-center gap-1.5 text-emerald-400/90">
            <WifiOff className="h-3.5 w-3.5" />
            <span>100% Offline · Zero AI</span>
          </div>
          <div className="mt-1 font-mono text-[10px] text-slate-600">
            API Proxy: 127.0.0.1:8000
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Bar */}
        <header className="flex flex-wrap items-center justify-between gap-2.5 border-b border-slate-800 bg-slate-900/60 px-5 py-2.5 backdrop-blur-sm">
          <div>
            <h1 className="text-sm font-semibold text-slate-100">
              {NAV_ITEMS.find((n) => n.id === tab)?.label}
            </h1>
            <p className="text-[11px] text-slate-500">
              Deterministic Lean OCSF · DuckDB + Parquet · SHA-256 Audit Chain
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Case selector */}
            <div className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs">
              <span className="text-slate-500">Case:</span>
              <input
                type="text"
                value={caseId}
                onChange={(e) => setCaseId(e.target.value)}
                list="case-id-options"
                className="w-32 bg-transparent font-mono text-slate-200 focus:outline-none"
                aria-label="Case ID"
              />
              <datalist id="case-id-options">
                <option value="default" />
                {bundleId && <option value={bundleId} />}
              </datalist>
            </div>

            {/* Bearer token */}
            <div
              className={`flex items-center gap-1.5 rounded-lg border bg-slate-950 px-2.5 py-1 text-xs transition ${
                !connected && !token.trim()
                  ? 'border-cyan-500/50 ring-1 ring-cyan-500/20'
                  : 'border-slate-700'
              }`}
            >
              <KeyRound className="h-3.5 w-3.5 text-slate-500" />
              <input
                type="password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="CYBERTRACE_TOKEN"
                className="w-36 bg-transparent font-mono text-slate-200 placeholder-slate-500 focus:outline-none"
                aria-label="Bearer token"
              />
            </div>

            <button
              type="button"
              onClick={loadAll}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1 text-xs font-semibold text-white transition hover:bg-cyan-500 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              {loading ? 'Loading…' : 'Load Case'}
            </button>
          </div>
        </header>

        {/* Body */}
        <main className="flex-1 overflow-y-auto px-5 py-4">
          {/* Prominent 409 INTEGRITY_FAILURE Tamper Alert Banner */}
          {integrityFailure && (
            <div
              role="alert"
              className="mb-4 rounded-xl border-2 border-red-500 bg-red-950/80 p-5 shadow-2xl shadow-red-950/60"
            >
              <div className="flex items-start gap-4">
                <AlertOctagon className="mt-0.5 h-7 w-7 shrink-0 text-red-400" />
                <div>
                  <h2 className="text-base font-bold tracking-tight text-red-200">
                    409 INTEGRITY_FAILURE — Evidence Tamper Detected
                  </h2>
                  <p className="mt-1 text-xs text-red-300/90">
                    CyberTrace refused to render untrusted data because custody verification,
                    Parquet partition hashes, or the SHA-256 <code className="text-red-100">audit_chain</code>{' '}
                    failed integrity checks.
                  </p>
                  <div className="mt-2.5 rounded-lg bg-red-950/90 px-3 py-2 font-mono text-xs text-red-200 ring-1 ring-red-500/40">
                    {integrityFailure}
                  </div>
                </div>
              </div>
            </div>
          )}

          {error && !integrityFailure && (
            <div
              className={`mb-3.5 flex items-center justify-between gap-3 rounded-lg border px-3.5 py-2 text-xs ${
                !token.trim()
                  ? 'border-cyan-500/30 bg-cyan-950/25 text-cyan-200'
                  : 'border-amber-500/40 bg-amber-950/30 text-amber-200'
              }`}
            >
              <span>{error}</span>
              <button
                type="button"
                onClick={() => setError(null)}
                className="shrink-0 font-mono text-[10px] opacity-70 hover:opacity-100"
              >
                DISMISS
              </button>
            </div>
          )}

          {/* Refuse to render views when integrity failure is active */}
          {integrityFailure ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-10 text-center text-sm text-slate-400">
              All analytical views are locked until evidence integrity is restored and re-verified.
            </div>
          ) : (
            <>
              {tab === 'overview' && (
                <OverviewView
                  caseId={caseId}
                  connected={connected}
                  manifest={manifest}
                  verifyResult={verifyResult}
                  gaps={gaps}
                  correlations={correlations}
                  graph={graph}
                  onNavigate={setTab}
                  onVerify={handleVerify}
                  verifying={verifying}
                />
              )}
              {tab === 'graph' && <AttackGraphView graph={graph} />}
              {tab === 'timeline' && <TimelineGapsView gaps={gaps} graph={graph} />}
              {tab === 'correlations' && (
                <CorrelationsView
                  correlations={correlations}
                  includeSuppressed={includeSuppressed}
                  onToggleSuppressed={handleToggleSuppressed}
                  loading={corrLoading}
                />
              )}
              {tab === 'report' && (
                <ReportExportView
                  caseId={caseId}
                  token={token.trim()}
                  onIntegrityError={triggerIntegrityFailure}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  )
}
