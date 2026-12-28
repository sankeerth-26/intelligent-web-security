import { useEffect, useRef, useState } from 'react'
import { errorMessage } from './format'

/**
 * A small accessible confirmation dialog for destructive actions, mirroring the
 * native-<dialog> pattern of LabApprovalDialog. The parent owns open/close and runs
 * the action via onConfirm; the dialog shows progress and any error in place. On
 * success the parent closes it.
 */
export function ConfirmDialog({
  title,
  message,
  confirmLabel = 'Delete',
  busyLabel = 'Deleting…',
  onConfirm,
  onClose,
}: {
  title: string
  message: string
  confirmLabel?: string
  busyLabel?: string
  onConfirm: () => Promise<void>
  onClose: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    // Development mode runs effects twice, and some browsers refuse to open twice.
    if (dialog.current && !dialog.current.open) dialog.current.showModal()
  }, [])

  async function handleConfirm() {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await onConfirm()
    } catch (err) {
      setError(errorMessage(err))
      setBusy(false)
    }
  }

  return (
    <dialog
      ref={dialog}
      className="lab-dialog confirm-dialog"
      aria-labelledby="confirm-dialog-title"
      onCancel={(event) => {
        event.preventDefault()
        if (!busy) onClose()
      }}
      onClose={onClose}
    >
      <h2 id="confirm-dialog-title">{title}</h2>
      <p>{message}</p>
      {error && (
        <p className="notice notice--error" role="alert">
          {error}
        </p>
      )}
      <div className="lab-dialog__actions">
        <button className="button button--quiet" onClick={onClose} disabled={busy}>
          Cancel
        </button>
        <button
          className="button button--danger"
          onClick={() => void handleConfirm()}
          disabled={busy}
        >
          {busy ? busyLabel : confirmLabel}
        </button>
      </div>
    </dialog>
  )
}
