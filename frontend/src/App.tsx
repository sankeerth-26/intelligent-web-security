import { useEffect, useState } from 'react'

type ConnectionState = 'checking' | 'connected' | 'disconnected'

const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000').replace(/\/$/, '')

export default function App() {
  const [connection, setConnection] = useState<ConnectionState>('checking')

  useEffect(() => {
    let active = true

    async function checkBackend() {
      try {
        const response = await fetch(`${apiBaseUrl}/api/health`)
        const payload: unknown = await response.json()
        const healthy = response.ok && typeof payload === 'object' && payload !== null && 'status' in payload && payload.status === 'ok'
        if (active) setConnection(healthy ? 'connected' : 'disconnected')
      } catch {
        if (active) setConnection('disconnected')
      }
    }

    void checkBackend()
    const intervalId = window.setInterval(checkBackend, 5000)
    return () => {
      active = false
      window.clearInterval(intervalId)
    }
  }, [])

  const labels: Record<ConnectionState, string> = {
    checking: 'Checking backend…',
    connected: 'Backend Connected',
    disconnected: 'Backend Disconnected',
  }

  return (
    <main className="page-shell">
      <section className="status-card" aria-labelledby="page-title">
        <div className="brand-mark" aria-hidden="true">IW</div>
        <p className="eyebrow">Development foundation</p>
        <h1 id="page-title">Intelligent Web Security</h1>
        <p className="intro">The application foundation is ready for future development.</p>
        <div className={`connection connection--${connection}`} role="status" aria-live="polite">
          <span className="connection-dot" aria-hidden="true" />
          {labels[connection]}
        </div>
        <p className="endpoint">API health · <code>GET /api/health</code></p>
      </section>
      <footer>Authorized assessment platform · Development environment</footer>
    </main>
  )
}
