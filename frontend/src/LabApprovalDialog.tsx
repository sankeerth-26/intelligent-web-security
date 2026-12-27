import { useEffect, useRef, useState } from 'react'
import {
  ApiError,
  approveLabAssessment,
  startAssessment,
  type Assessment,
  type LabApproval,
  type LocalLab,
} from './api'
import { errorMessage } from './format'

/** The backend says that this approval is gone, so a new one can be given. */
const APPROVE_AGAIN = new Set(['approval_missing', 'approval_expired'])

function duration(seconds: number): string {
  const minutes = Math.floor(seconds / 60)
  const rest = String(seconds % 60).padStart(2, '0')
  return `${minutes}:${rest}`
}

/**
 * Asks for an explicit approval of one lab assessment and then starts it. All details
 * come from the backend, which checks every one of them again. Nothing can be edited.
 */
export function LabApprovalDialog({
  assessment,
  targetName,
  lab,
  onStarted,
  onClose,
}: {
  assessment: Assessment
  targetName: string
  lab: LocalLab
  onStarted: (assessment: Assessment) => void
  onClose: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const approvedNote = useRef<HTMLParagraphElement>(null)
  const [confirmed, setConfirmed] = useState(false)
  const [approval, setApproval] = useState<LabApproval | null>(null)
  const [busy, setBusy] = useState<'approving' | 'starting' | null>(null)
  const [error, setError] = useState('')
  // Set when nothing more can be done here, for example after a used approval.
  const [ended, setEnded] = useState(false)
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    // Development mode runs effects twice, and some browsers refuse to open twice.
    if (dialog.current && !dialog.current.open) dialog.current.showModal()
  }, [])

  useEffect(() => {
    if (!approval) return
    approvedNote.current?.focus()
    const intervalId = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(intervalId)
  }, [approval])

  const secondsLeft = approval
    ? Math.ceil((new Date(approval.expires_at).getTime() - now) / 1000)
    : 0
  // An unreadable time counts as expired. The backend decides in any case.
  const isApproved = approval !== null && (secondsLeft > 0 || busy === 'starting')
  const hasExpired = approval !== null && !isApproved

  async function handleApprove() {
    if (busy || !confirmed) return
    setBusy('approving')
    setError('')
    setApproval(null)
    try {
      const result = await approveLabAssessment(assessment.id, lab)
      if (
        result.assessment_id !== assessment.id ||
        result.origin !== lab.origin ||
        result.max_requests !== lab.max_requests
      ) {
        setError('The approval does not match the details shown here, so it cannot be used.')
        setEnded(true)
        return
      }
      setNow(Date.now())
      setApproval(result)
      // A later approval needs a new confirmation.
      setConfirmed(false)
    } catch (err) {
      setError(errorMessage(err))
      setEnded(err instanceof ApiError && (err.code !== null || err.status === 404))
    } finally {
      setBusy(null)
    }
  }

  async function handleStart() {
    if (busy || !isApproved) return
    setBusy('starting')
    setError('')
    try {
      onStarted(await startAssessment(assessment.id))
    } catch (err) {
      const code = err instanceof ApiError ? err.code : null
      if (code !== null && APPROVE_AGAIN.has(code)) {
        setApproval(null)
        setError(errorMessage(err))
      } else if (code === 'lab_busy') {
        // The approval is still unused, so starting can be tried again.
        setError(errorMessage(err))
      } else {
        const unclear = err instanceof ApiError && err.status === null
        setError(
          errorMessage(err) +
            (unclear ? ' It is not clear whether the run started. Close this window to check.' : ''),
        )
        setEnded(true)
      }
      setBusy(null)
    }
  }

  return (
    <dialog
      ref={dialog}
      className="lab-dialog"
      aria-labelledby="lab-dialog-title"
      onCancel={(event) => {
        event.preventDefault()
        if (!busy) onClose()
      }}
      // Browsers close a dialog on a second Escape, whatever the handler above does.
      onClose={onClose}
    >
      <h2 id="lab-dialog-title">Approve local lab assessment #{assessment.id}</h2>
      <p>
        Sentinel will send real requests to one application on this computer. Continue only if you
        are authorized to assess it.
      </p>
      <dl className="lab-dialog__facts">
        <div>
          <dt>Assessment</dt>
          <dd>
            #{assessment.id} for {targetName}
          </dd>
        </div>
        <div>
          <dt>Application</dt>
          <dd>{lab.application}</dd>
        </div>
        <div>
          <dt>Exact address</dt>
          <dd>
            <code>{lab.origin}</code>
          </dd>
        </div>
        <div>
          <dt>Fixed requests</dt>
          <dd>
            <ul aria-label="Fixed requests">
              {lab.requests.map((request) => (
                <li key={request}>
                  <code>{request}</code>
                </li>
              ))}
            </ul>
          </dd>
        </div>
        <div>
          <dt>Request limit</dt>
          <dd>At most {lab.max_requests} for this run</dd>
        </div>
        <div>
          <dt>Approval</dt>
          <dd>
            {isApproved
              ? `Valid until ${new Date(approval.expires_at).toLocaleTimeString()}, for one start`
              : `Expires ${Math.round(lab.approval_seconds / 60)} minutes after you approve, for one start`}
          </dd>
        </div>
      </dl>

      {(error || hasExpired) && (
        <p className="notice notice--error" role="alert">
          {error || 'The approval expired and nothing was started. Confirm again to continue.'}
        </p>
      )}

      {!ended && isApproved && (
        <p className="notice notice--success" ref={approvedNote} tabIndex={-1}>
          Approved. Nothing has been sent yet. Time left to start: {duration(Math.max(secondsLeft, 0))}
        </p>
      )}
      {!ended && !isApproved && (
        <label className="lab-dialog__confirm">
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(event) => setConfirmed(event.target.checked)}
            disabled={busy !== null}
          />
          {lab.confirmation}
        </label>
      )}

      <div className="lab-dialog__actions">
        <button className="button button--quiet" onClick={onClose} disabled={busy !== null}>
          {ended ? 'Close' : isApproved ? 'Close without starting' : 'Cancel'}
        </button>
        {!ended &&
          (isApproved ? (
            <button
              key="start"
              className="button button--primary"
              onClick={() => void handleStart()}
              disabled={busy !== null}
            >
              {busy === 'starting' ? 'Starting…' : 'Start assessment'}
            </button>
          ) : (
            <button
              key="approve"
              className="button button--primary"
              onClick={() => void handleApprove()}
              disabled={!confirmed || busy !== null}
            >
              {busy === 'approving' ? 'Approving…' : 'Approve'}
            </button>
          ))}
      </div>
    </dialog>
  )
}
