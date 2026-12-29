import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  EyeOff,
  FileDown,
  FileWarning,
  GitBranch,
  Link2,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { shortHash } from '../api'
import type {
  CorrelationsResponse,
  GapsResponse,
  GraphResponse,
  ManifestResponse,
  NavTab,
  VerifyResponse,
} from '../types'

interface OverviewViewProps {
  caseId: string
  connected: boolean
  manifest: ManifestResponse | null
  verifyResult: VerifyResponse | null
  gaps: GapsResponse | null
  correlations: CorrelationsResponse | null
  graph: GraphResponse | null
  onNavigate: (tab: NavTab) => void
  onVerify: () => void
  verifying: boolean
}

export default function OverviewView({
  caseId,
  connected,
  manifest,
  verifyResult,
  gaps,
  correlations,
  graph,
  onNavigate,
  onVerify,
  verifying,
}: OverviewViewProps) {
  const totalRawEvents =
    verifyResult?.records ??
    manifest?.manifest.files.reduce((acc, f) => acc + (f.details?.records || 0), 0) ??
    null
  const activeCount = correlations?.summary.active_count ?? 0
  const suppressedCount = correlations?.summary.suppressed_count ?? 0
  const gapCount = gaps?.summary.total ?? 0
  const benignRestarts = gaps?.diagnostics.benign_restarts ?? []

  // Distinguish clearly between disconnected (awaiting token) and actual custody status.
  const statusLabel = !connected
    ? 'NOT CONNECTED'
    : (verifyResult?.status ?? (manifest ? 'UNANCHORED' : 'UNSEALED'))
  const integrityOk = verifyResult ? verifyResult.integrity_ok : manifest !== null
  const head = verifyResult?.checked_through ?? manifest?.checkpoint

  const bannerTheme = !connected
    ? 'border-slate-700/80 border-l-[3px] border-l-cyan-500/80 bg-slate-900/70'
    : statusLabel === 'PASS'
      ? 'border-emerald-500/35 border-l-[3px] border-l-emerald-400 bg-emerald-950/25'
      : statusLabel === 'FAIL'
        ? 'border-red-500/50 border-l-[3px] border-l-red-400 bg-red-950/35'
        : 'border-amber-500/35 border-l-[3px] border-l-amber-400 bg-amber-950/20'

  const statusBadgeTheme = !connected
    ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30'
    : statusLabel === 'PASS'
      ? 'bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/30'
      : statusLabel === 'FAIL'
        ? 'bg-red-500/25 text-red-300 ring-1 ring-red-500/40'
        : 'bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/30'

  return (
    <div className="space-y-3.5">
      {/* Compact Custody Verification Banner */}
      <div className={`rounded-xl border px-4 py-3 ${bannerTheme}`}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            {!connected ? (
              <Link2 className="h-5 w-5 shrink-0 text-cyan-400" />
            ) : statusLabel === 'PASS' ? (
              <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" />
            ) : statusLabel === 'FAIL' ? (
              <ShieldAlert className="h-5 w-5 shrink-0 text-red-400" />
            ) : (
              <AlertTriangle className="h-5 w-5 shrink-0 text-amber-400" />
            )}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-slate-100">
                  Chain of Custody &amp; Integrity Status
                </h2>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-semibold tracking-wider ${statusBadgeTheme}`}
                >
                  {statusLabel}
                </span>
                {connected && (
                  <span className="rounded-full bg-slate-800/90 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                    integrity_ok={String(integrityOk)}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-[11px] text-slate-400">
                {!connected
                  ? 'Enter your session bearer token in the top bar and click Load Case to inspect sealed evidence.'
                  : '100% offline deterministic verification across SQLite SHA-256 audit_chain, source files, and Apache Parquet.'}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onVerify}
            disabled={!connected || verifying}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-[11px] font-medium text-slate-200 transition hover:border-cyan-500/60 hover:text-cyan-200 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            {verifying ? 'Verifying…' : 'Run /verify'}
          </button>
        </div>

        <div className="mt-2.5 grid grid-cols-2 gap-3 border-t border-slate-800/80 pt-2.5 text-[11px] lg:grid-cols-4">
          <div className="min-w-0">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">Case ID</div>
            <div className="mt-0.5 truncate font-mono text-slate-200" title={caseId}>
              {caseId}
            </div>
          </div>
          <div className="min-w-0">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">Bundle SHA-256</div>
            <div
              className="mt-0.5 truncate font-mono text-slate-200"
              title={manifest?.bundle_sha256 || (connected ? 'Unsealed' : 'Awaiting connection')}
            >
              {!connected
                ? '—'
                : manifest?.bundle_sha256
                  ? shortHash(manifest.bundle_sha256, 10)
                  : 'UNSEALED'}
            </div>
          </div>
          <div className="min-w-0">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">
              Audit Chain Head
            </div>
            <div
              className="mt-0.5 truncate font-mono text-slate-200"
              title={head?.entry_hash || ''}
            >
              {head ? `seq #${head.seq} · ${shortHash(head.entry_hash, 8)}` : '—'}
            </div>
          </div>
          <div className="min-w-0">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">
              Total Raw Events
            </div>
            <div className="mt-0.5 font-mono text-slate-200">
              {totalRawEvents !== null ? totalRawEvents.toLocaleString() : '—'}
            </div>
          </div>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-800 border-l-[3px] border-l-cyan-500 bg-slate-900/75 px-4 py-3 transition hover:border-slate-700 hover:bg-slate-900">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[10px] font-semibold uppercase tracking-wider">
              Raw OCSF Events
            </span>
            <Activity className="h-3.5 w-3.5 text-cyan-400" />
          </div>
          <div className="mt-1 font-mono text-2xl font-semibold text-slate-100">
            {totalRawEvents !== null ? totalRawEvents.toLocaleString() : '—'}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500">
            {connected
              ? `${manifest?.manifest.files.length ?? 0} sealed source file(s)`
              : 'Not connected'}
          </div>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('correlations')}
          className="rounded-xl border border-slate-800 border-l-[3px] border-l-rose-500 bg-slate-900/75 px-4 py-3 text-left transition hover:border-rose-500/40 hover:bg-slate-900"
        >
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[10px] font-semibold uppercase tracking-wider">
              Active Findings
            </span>
            <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
          </div>
          <div className="mt-1 font-mono text-2xl font-semibold text-rose-300">
            {connected ? activeCount : '—'}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500">Sigma v2 DuckDB correlations</div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('correlations')}
          className="rounded-xl border border-slate-800 border-l-[3px] border-l-slate-500 bg-slate-900/75 px-4 py-3 text-left transition hover:border-slate-600 hover:bg-slate-900"
        >
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[10px] font-semibold uppercase tracking-wider">
              Suppressed Noise
            </span>
            <EyeOff className="h-3.5 w-3.5 text-slate-400" />
          </div>
          <div className="mt-1 font-mono text-2xl font-semibold text-slate-200">
            {connected ? suppressedCount.toLocaleString() : '—'}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500">Raw events preserved untouched</div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('timeline')}
          className="rounded-xl border border-slate-800 border-l-[3px] border-l-amber-500 bg-slate-900/75 px-4 py-3 text-left transition hover:border-amber-500/40 hover:bg-slate-900"
        >
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[10px] font-semibold uppercase tracking-wider">
              GAP_EVENT Blind Spots
            </span>
            <FileWarning className="h-3.5 w-3.5 text-amber-400" />
          </div>
          <div className="mt-1 font-mono text-2xl font-semibold text-amber-300">
            {connected ? gapCount : '—'}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500">
            {connected
              ? `${benignRestarts.length} benign restart(s) suppressed`
              : 'Clears, holes & clock jumps'}
          </div>
        </button>
      </div>

      {/* Breakdown Cards */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Active Findings by Rule
          </h3>
          <div className="mt-2.5 space-y-1.5">
            {correlations && Object.keys(correlations.summary.by_rule_active).length > 0 ? (
              Object.entries(correlations.summary.by_rule_active).map(([rule, count]) => (
                <div
                  key={rule}
                  className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-950/60 px-3 py-1.5 text-xs transition hover:border-slate-700"
                >
                  <code className="text-cyan-300">{rule}</code>
                  <span className="rounded bg-rose-500/20 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-300">
                    {count}
                  </span>
                </div>
              ))
            ) : (
              <p className="py-2 text-xs text-slate-500">
                {connected ? 'No active findings.' : 'Load a case to inspect rule matches.'}
              </p>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Detected Blind Spots (GAP_EVENT)
          </h3>
          <div className="mt-2.5 space-y-1.5">
            {gaps && Object.keys(gaps.summary.by_kind).length > 0 ? (
              Object.entries(gaps.summary.by_kind).map(([kind, count]) => (
                <div
                  key={kind}
                  className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-950/60 px-3 py-1.5 text-xs transition hover:border-slate-700"
                >
                  <code className="text-amber-300">{kind}</code>
                  <span className="rounded bg-amber-500/20 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-300">
                    {count}
                  </span>
                </div>
              ))
            ) : (
              <p className="py-2 text-xs text-slate-500">
                {connected ? 'No gap events detected.' : 'Load a case to scan for blind spots.'}
              </p>
            )}
            {benignRestarts.length > 0 && (
              <div className="rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-1.5 text-[11px] text-slate-400">
                Suppressed {benignRestarts.length} benign Eventlog restart(s) (1100 → 4608 within
                15m window, delta {Math.round(benignRestarts[0].restart_delta_ms / 1000)}s).
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Quick Actions */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <button
          type="button"
          onClick={() => onNavigate('graph')}
          className="group flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/65 px-4 py-3 text-left transition hover:border-cyan-500/50 hover:bg-slate-900"
        >
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-cyan-500/10 text-cyan-400 transition group-hover:bg-cyan-500/20">
            <GitBranch className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="text-xs font-semibold text-slate-100">Open Attack Graph</div>
            <div className="truncate text-[11px] text-slate-500">
              {graph
                ? `${graph.summary.node_count} nodes · ${graph.summary.edge_count} edges`
                : 'Interactive React Flow'}
            </div>
          </div>
        </button>
        <button
          type="button"
          onClick={() => onNavigate('timeline')}
          className="group flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/65 px-4 py-3 text-left transition hover:border-amber-500/50 hover:bg-slate-900"
        >
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-amber-500/10 text-amber-400 transition group-hover:bg-amber-500/20">
            <Clock className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="text-xs font-semibold text-slate-100">Inspect Timeline &amp; Gaps</div>
            <div className="truncate text-[11px] text-slate-500">
              Clock-jump uncertainty &amp; clears
            </div>
          </div>
        </button>
        <button
          type="button"
          onClick={() => onNavigate('report')}
          className="group flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/65 px-4 py-3 text-left transition hover:border-emerald-500/50 hover:bg-slate-900"
        >
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-emerald-500/10 text-emerald-400 transition group-hover:bg-emerald-500/20">
            <FileDown className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="text-xs font-semibold text-slate-100">Export Evidence Report</div>
            <div className="truncate text-[11px] text-slate-500">
              JSON · Markdown · OWASP-safe CSV
            </div>
          </div>
        </button>
      </div>
    </div>
  )
}
