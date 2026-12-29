import type {
  CorrelationsResponse,
  GapsResponse,
  GraphResponse,
  ManifestResponse,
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

export async function fetchManifest(token: string): Promise<ManifestResponse | null> {
  try {
    return await request<ManifestResponse>('/manifest', token)
  } catch (err) {
    if (err instanceof ApiError && err.status === 409 && err.code === 'NOT_SEALED') {
      return null
    }
    throw err
  }
}

export async function verifyCase(token: string, bundleSha256?: string): Promise<VerifyResponse> {
  return request<VerifyResponse>('/verify', token, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(bundleSha256 ? { bundle_sha256: bundleSha256 } : {}),
  })
}

export async function fetchGaps(
  caseId: string,
  token: string,
  filters?: { kind?: string; host?: string },
): Promise<GapsResponse> {
  const params = new URLSearchParams()
  if (filters?.kind) params.set('kind', filters.kind)
  if (filters?.host) params.set('host', filters.host)
  const qs = params.toString()
  return request<GapsResponse>(`/cases/${encodeURIComponent(caseId)}/gaps${qs ? `?${qs}` : ''}`, token)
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

export async function fetchGraph(
  caseId: string,
  token: string,
  includeSuppressed = false,
): Promise<GraphResponse> {
  const qs = includeSuppressed ? '?include_suppressed=true' : ''
  return request<GraphResponse>(`/cases/${encodeURIComponent(caseId)}/graph${qs}`, token)
}

export async function downloadReport(
  caseId: string,
  token: string,
  format: ReportFormat,
): Promise<{ filename: string; sha256: string; bytes: number }> {
  const res = await fetch(
    `${BASE_URL}/cases/${encodeURIComponent(caseId)}/report?format=${encodeURIComponent(format)}`,
    {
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
  const sha256 = res.headers.get('X-Content-SHA256') || 'unavailable'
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
  URL.revokeObjectURL(url)

  return { filename, sha256, bytes: blob.size }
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
