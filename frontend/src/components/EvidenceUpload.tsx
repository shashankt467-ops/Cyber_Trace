import { useEffect, useRef, useState } from 'react'
import { FileUp, LoaderCircle, X } from 'lucide-react'
import { ApiError } from '../api'
import { count } from './Display'

interface Props {
  caseId: string
  busy: boolean
  onImport: (files: File[], origin: string) => Promise<void>
  close: () => void
}

export default function EvidenceUpload({ caseId, busy, onImport, close }: Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  const picker = useRef<HTMLInputElement>(null)
  const [files, setFiles] = useState<File[]>([])
  const [origin, setOrigin] = useState('')
  const [error, setError] = useState('')
  const [uncertain, setUncertain] = useState(false)

  useEffect(() => {
    const modal = dialog.current!
    modal.showModal()
    return () => modal.close()
  }, [])

  function choose(list: FileList | null) {
    if (!list?.length || busy || uncertain) return
    const selected = Array.from(list)
    const limit = 128 * 1024 * 1024
    const invalid = selected.some(f => !f.size || f.size > limit) ||
      selected.reduce((sum, f) => sum + f.size, 0) > 4 * limit
    setError(invalid ? 'Choose nonempty files up to 128 MiB each and 512 MiB per batch.' : '')
    setFiles(invalid ? [] : selected)
  }

  async function submit() {
    if (!files.length || busy || uncertain || !origin.trim()) return
    setError('')
    try {
      await onImport(files, origin.trim())
    } catch (err) {
      if (err instanceof ApiError && err.status < 500) {
        setError(`Upload rejected (${err.code}). Check the files and case status.`)
      } else {
        setUncertain(true)
        setError('No receipt received. Close this window and reload the case to check the count before retrying.')
      }
    }
  }

  return (
    <dialog className="upload-dialog" ref={dialog} aria-labelledby="upload-heading"
      onCancel={e => { e.preventDefault(); if (!busy) close() }}>
      <form onSubmit={e => { e.preventDefault(); void submit() }}>
        <div className="flex items-center justify-between">
          <h2 id="upload-heading">Upload evidence</h2>
          <button type="button" className="icon-button" aria-label="Close upload" disabled={busy} onClick={close}><X size={17} /></button>
        </div>
        <p className="muted break-all">Files will be added to <b>{caseId}</b>. Existing evidence stays in place. Uploading a file twice adds a second copy.</p>
        <input hidden type="file" multiple ref={picker} onChange={e => { choose(e.target.files); e.target.value = '' }} />
        <button className="upload-target" type="button" disabled={busy || uncertain}
          onClick={() => picker.current?.click()} onDragOver={e => e.preventDefault()}
          onDrop={e => { e.preventDefault(); choose(e.dataTransfer.files) }}>
          <FileUp size={26} />
          Choose files or drop them here
          <span className="muted">JSON, JSONL, CSV, EVTX, syslog, auditd, LOG or TXT</span>
        </button>
        {!!files.length && <ul>{files.map((f, i) => <li key={i}>
          <span className="break-all">{f.name}</span><code>{count(f.size)} B</code>
        </li>)}</ul>}
        <label>Evidence source
          <input className="field w-full mt-2" required maxLength={512} disabled={busy || uncertain}
            placeholder="Host or system where the logs came from" value={origin} onChange={e => setOrigin(e.target.value)} />
        </label>
        {error && <p role="alert" className="blind">{error}</p>}
        <div className="flex justify-end gap-3">
          <button className="btn" type="button" disabled={busy} onClick={close}>Cancel</button>
          <button className="btn primary" disabled={busy || uncertain || !files.length || !origin.trim()}>
            {busy ? <><LoaderCircle size={16} className="animate-spin" />Importing…</> : 'Import and analyze'}
          </button>
        </div>
      </form>
    </dialog>
  )
}
