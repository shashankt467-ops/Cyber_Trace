import { useState } from 'react'
import { Check, Copy, FileSearch } from 'lucide-react'
import type { Finding, GapEvent } from '../types'

export const count = (n?: number | null) => n == null ? '—' : n.toLocaleString('en-US')

export function gapName(kind: string) {
  const names: Record<string, string> = {
    CLOCK_JUMP: 'Clock change', CLEAR_OBSERVED: 'Log cleared', SEQUENCE_HOLE: 'Missing record IDs',
    SERVICE_STOP_NO_START: 'Logging stopped', COUNTER_RESET: 'Record counter reset',
  }
  return names[kind] ?? kind.toLowerCase().replaceAll('_', ' ')
}

export function ruleName(id: string) {
  const names: Record<string, string> = {
    brute_force_then_success: 'Failed logins followed by success',
    suspicious_powershell_chain: 'Login and script launch',
    process_file_modification: 'File changes by process',
    process_outbound_network: 'Outbound connections',
    benign_service_restart: 'Service restart',
  }
  return names[id] ?? id.replaceAll('_', ' ')
}

export function gapLabel(gap: GapEvent) {
  const delta = gap.details.clock_jump_ms
  return gap.kind === 'CLOCK_JUMP' && typeof delta === 'number'
    ? `Clock change ${delta > 0 ? '+' : ''}${delta / 1000}s` : gapName(gap.kind)
}

export function findingName(f: Finding) {
  if (f.claim_key === 'PROCESS_FILE_STAGED_EXECUTION') return 'File written and executed'
  return ruleName(f.rule_id)
}

export function Empty({ title = 'No case loaded', detail = 'Enter a bearer token and select Load case.' }) {
  return (
    <div className="empty">
      <FileSearch size={30} strokeWidth={1.5} />
      <strong>{title}</strong>
      <span>{detail}</span>
    </div>
  )
}

export function EvidenceValue({ label, value }: { label: string; value: string }) {
  const [message, setMessage] = useState('')
  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setMessage('Copied')
    } catch {
      setMessage('Select the text to copy it manually.')
    }
    window.setTimeout(() => setMessage(''), 1800)
  }
  return (
    <div className="evidence-value">
      <div className="flex items-center gap-2">
        {label}
        <span role="status" className="ml-auto">{message}</span>
        <button className="icon-button" aria-label={`Copy ${label}`} onClick={copy}>
          {message === 'Copied' ? <Check size={14} /> : <Copy size={14} />}
        </button>
      </div>
      <code>{value}</code>
    </div>
  )
}
