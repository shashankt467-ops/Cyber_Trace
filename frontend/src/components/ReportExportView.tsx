import { useState } from 'react'
import { CheckCircle2, FileCode, FileSpreadsheet, FileText, Download } from 'lucide-react'
import { downloadReport } from '../api'
import type { ReportFormat } from '../types'

interface ReportExportViewProps {
  caseId: string
  token: string
  onIntegrityError: (code: string) => void
}

interface ExportRecord {
  format: ReportFormat
  filename: string
  sha256: string
  bytes: number
  timestamp: string
}

const FORMATS: Array<{
  format: ReportFormat
  title: string
  desc: string
  badge: string
  icon: typeof FileCode
}> = [
  {
    format: 'json',
    title: 'JSON Report',
    desc: 'Canonical evidence-locked machine-readable export with custody header, findings, GAP_EVENTs, and graph edges.',
    badge: 'application/json',
    icon: FileCode,
  },
  {
    format: 'md',
    title: 'Markdown Report',
    desc: 'Human-readable incident narrative with MITRE tags, custody verification block, and exact SHA-256 citation tables.',
    badge: 'text/markdown',
    icon: FileText,
  },
  {
    format: 'csv',
    title: 'CSV Report (OWASP-Safe)',
    desc: 'Spreadsheet-ready RFC 4180 export with formula-injection neutralization (=, +, -, @, full-width, control chars).',
    badge: 'text/csv',
    icon: FileSpreadsheet,
  },
]

export default function ReportExportView({
  caseId,
  token,
  onIntegrityError,
}: ReportExportViewProps) {
  const [busyFormat, setBusyFormat] = useState<ReportFormat | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [history, setHistory] = useState<ExportRecord[]>([])

  async function handleExport(fmt: ReportFormat) {
    setBusyFormat(fmt)
    setError(null)
    try {
      const res = await downloadReport(caseId, token, fmt)
      setHistory((prev) => [
        {
          format: fmt,
          filename: res.filename,
          sha256: res.sha256,
          bytes: res.bytes,
          timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
        },
        ...prev,
      ])
    } catch (err) {
      const e = err as { name?: string; code?: string; message?: string }
      if (e.name === 'IntegrityError') {
        onIntegrityError(e.code || 'INTEGRITY_FAILURE')
      } else {
        setError(e.message || 'Failed to download report.')
      }
    } finally {
      setBusyFormat(null)
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {FORMATS.map(({ format, title, desc, badge, icon: Icon }) => (
          <div
            key={format}
            className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/70 p-5"
          >
            <div>
              <div className="flex items-center justify-between">
                <Icon className="h-6 w-6 text-cyan-400" />
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                  {badge}
                </span>
              </div>
              <h3 className="mt-3 text-base font-semibold text-slate-100">{title}</h3>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{desc}</p>
            </div>

            <button
              type="button"
              onClick={() => handleExport(format)}
              disabled={busyFormat !== null}
              className="mt-5 inline-flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-cyan-500 disabled:opacity-50"
            >
              <Download className="h-4 w-4" />
              {busyFormat === format ? 'Exporting…' : `Download ${format.toUpperCase()}`}
            </button>
          </div>
        ))}
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <h3 className="text-sm font-semibold text-slate-200">
          Session Export Receipts (<code className="text-cyan-300">X-Content-SHA256</code>)
        </h3>
        {history.length === 0 ? (
          <p className="mt-2 text-xs text-slate-500">
            No exports yet in this session. Each download verifies Parquet/custody integrity first
            and returns its exact SHA-256 digest header.
          </p>
        ) : (
          <div className="mt-3 space-y-2">
            {history.map((item, idx) => (
              <div
                key={`${item.filename}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5 text-xs"
              >
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  <span className="font-mono font-medium text-slate-100">{item.filename}</span>
                  <span className="text-slate-500">({item.bytes.toLocaleString()} B)</span>
                </div>
                <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
                  <span className="break-all text-emerald-300">{item.sha256}</span>
                  <span className="text-slate-500">{item.timestamp}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
