import type {
  CorrelationsResponse,
  GapsResponse,
  GraphResponse,
  ImportReceipt,
  LogResults,
  LogRow,
  ManifestResponse,
  OpenCustody,
  ReportFormat,
  VerifyResponse,
} from './types'

const BASE_URL = '/api'

export class ApiError extends Error {
  status: number
  code: string

  constructor(status: number, code: string, message?: string) {
    super(message || code)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

export class IntegrityError extends ApiError {
  constructor(code = 'INTEGRITY_FAILURE') {
    super(409, code, 'Evidence or custody verification failed. Refusing to render untrusted data.')
    this.name = 'IntegrityError'
  }
}

async function request<T>(path: string, token: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    ...(init?.headers as Record<string, string> | undefined),
  }
  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }

  const res = await fetch(`${BASE_URL}${path}`, {
    ...init,
    headers,
  })

  if (!res.ok) {
    let code = `HTTP_${res.status}`
    try {
      const payload = (await res.json()) as { error?: { code?: string } }
      if (payload?.error?.code) {
        code = payload.error.code
      }
    } catch {
      // Non-JSON error body
    }
    if (res.status === 409 && code === 'INTEGRITY_FAILURE') {
      throw new IntegrityError(code)
    }
    throw new ApiError(res.status, code)
  }

  return (await res.json()) as T
}

export async function fetchDashboard(caseId: string, token: string, includeSuppressed: boolean) {
  const data = await request<{
    manifest: ManifestResponse | null
    open_custody: OpenCustody | null
    gaps: GapsResponse
    correlations: CorrelationsResponse
    graph: GraphResponse
  }>(`/cases/${encodeURIComponent(caseId)}/dashboard?include_suppressed=${includeSuppressed}`,
     token, { cache: 'no-store', redirect: 'error' })
  if (data.manifest ? data.open_custody !== null : !data.open_custody?.integrity_ok || data.open_custody.sealed) {
    throw new IntegrityError()
  }
  return data
}

export async function verifyCase(token: string, bundleSha256?: string): Promise<VerifyResponse> {
  return request<VerifyResponse>('/verify', token, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(bundleSha256 ? { bundle_sha256: bundleSha256 } : {}),
  })
}

export function uploadEvidence(token: string, files: File[], origin: string) {
  const body = new FormData()
  for (const file of files) body.append('files[]', file)
  body.append('origin', origin)
  body.append('transfer_method', 'local browser upload')
  return request<ImportReceipt>('/ingest', token, { method: 'POST', body, redirect: 'error' })
}

export async function fetchCorrelations(
  caseId: string,
  token: string,
  options?: { includeSuppressed?: boolean; ruleId?: string; disposition?: string },
): Promise<CorrelationsResponse> {
  const params = new URLSearchParams()
  if (options?.includeSuppressed !== undefined) {
    params.set('include_suppressed', String(options.includeSuppressed))
  }
  if (options?.ruleId) params.set('rule_id', options.ruleId)
  if (options?.disposition) params.set('disposition', options.disposition)
  const qs = params.toString()
  return request<CorrelationsResponse>(
    `/cases/${encodeURIComponent(caseId)}/correlations${qs ? `?${qs}` : ''}`,
    token,
  )
}

async function sha256Hex(bytes: ArrayBuffer) {
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
}

export async function downloadReport(
  caseId: string,
  token: string,
  format: ReportFormat,
): Promise<void> {
  const res = await fetch(
    `${BASE_URL}/cases/${encodeURIComponent(caseId)}/report?format=${encodeURIComponent(format)}`,
    {
      cache: 'no-store', redirect: 'error',
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    },
  )

  if (!res.ok) {
    let code = `HTTP_${res.status}`
    try {
      const payload = (await res.json()) as { error?: { code?: string } }
      if (payload?.error?.code) code = payload.error.code
    } catch {
      // ignore
    }
    if (res.status === 409 && code === 'INTEGRITY_FAILURE') {
      throw new IntegrityError(code)
    }
    throw new ApiError(res.status, code)
  }

  const blob = await res.blob()
  const expected = res.headers.get('X-Content-SHA256')
  if (!expected || await sha256Hex(await blob.arrayBuffer()) !== expected) throw new IntegrityError('EXPORT_HASH_MISMATCH')
  const disposition = res.headers.get('Content-Disposition') || ''
  const match = disposition.match(/filename="([^"]+)"/)
  const filename = match ? match[1] : `${caseId}-report.${format}`

  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function exploreLogs(caseId: string, token: string, filters: {
  account?: string; behavior?: string
  text: string; host: string; code: string; class_uid: number | null
  from_ms: number | null; to_ms: number | null; review_only: boolean; offset: number; limit: number
}, signal: AbortSignal) {
  return request<LogResults>(`/cases/${encodeURIComponent(caseId)}/explore`, token, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(filters), signal, cache: 'no-store', redirect: 'error',
  })
}

export async function inspectLog(row: LogRow, token: string, signal: AbortSignal) {
  const path = `/events/${encodeURIComponent(row.event_id)}`
  const options = { signal, cache: 'no-store', redirect: 'error' } as const
  const event = await request<Record<string, unknown>>(path, token, options)
  if (event.sha256 !== row.sha256 || event.source_file_id !== row.source_file_id ||
      event.event_id !== row.event_id) throw new IntegrityError()
  const response = await fetch(BASE_URL + path + '/raw', {
    ...options, headers: { Authorization: `Bearer ${token}` },
  })
  if (response.status === 409) throw new IntegrityError()
  if (!response.ok) throw new ApiError(response.status, 'RAW_RECORD_UNAVAILABLE')
  if (response.headers.get('X-Content-SHA256') !== row.sha256) throw new IntegrityError()
  const bytes = new Uint8Array(await response.arrayBuffer())
  const hash = await sha256Hex(bytes.buffer)
  if (hash !== row.sha256 || bytes.length !== row.byte_length) throw new IntegrityError()
  const binary = row.parser === 'evtx'
  const preview = bytes.subarray(0, binary ? 512 : 8192)
  const raw = binary ? Array.from(preview, b => b.toString(16).padStart(2, '0')).join(' ')
    : new TextDecoder().decode(preview)
  return { event, raw, binary, truncated: bytes.length > preview.length }
}

export function formatUtc(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return 'UNDATED'
  return new Date(ms).toISOString().replace('T', ' ').replace('Z', ' UTC')
}

export function shortHash(hash: string | null | undefined, len = 12): string {
  if (!hash) return '—'
  if (hash.length <= len * 2) return hash
  return `${hash.slice(0, len)}…${hash.slice(-6)}`
}
