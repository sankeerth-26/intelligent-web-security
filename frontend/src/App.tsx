import { useEffect, useRef, useState } from 'react'
import { getHealth, getSystemInfo } from './api'
import { useLoad, useRoute, type Route } from './hooks'
import { FindingsPage } from './pages/FindingsPage'
import { OverviewPage } from './pages/OverviewPage'
import { ReportsPage } from './pages/ReportsPage'
import { SystemPage } from './pages/SystemPage'
import { TargetsPage } from './pages/TargetsPage'

type ConnectionState = 'checking' | 'connected' | 'disconnected'

const connectionLabels: Record<ConnectionState, string> = {
  checking: 'Checking backend…',
  connected: 'Backend Connected',
  disconnected: 'Backend Disconnected',
}

const navigation: { page: Route['page']; label: string }[] = [
  { page: 'overview', label: 'Overview' },
  { page: 'targets', label: 'Targets' },
  { page: 'findings', label: 'Findings' },
  { page: 'reports', label: 'Reports' },
  { page: 'system', label: 'System' },
]

function useConnection(): ConnectionState {
  const [connection, setConnection] = useState<ConnectionState>('checking')
  useEffect(() => {
    let active = true
    async function checkBackend() {
      try {
        const payload = await getHealth()
        if (active) setConnection(payload.status === 'ok' ? 'connected' : 'disconnected')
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
  return connection
}

export default function App() {
  const route = useRoute()
  const connection = useConnection()
  const { data: system, error, loading, reload, refresh } = useLoad(getSystemInfo)
  const main = useRef<HTMLElement>(null)
  const wasDisconnected = useRef(false)

  // A restarted backend may have a different configuration.
  useEffect(() => {
    if (connection === 'disconnected') wasDisconnected.current = true
    if (connection === 'connected' && wasDisconnected.current) {
      wasDisconnected.current = false
      void refresh()
    }
  }, [connection, refresh])

  useEffect(() => {
    const label = navigation.find((item) => item.page === route.page)?.label
    document.title = `${label} — Sentinel`
  }, [route.page])

  return (
    <div className="app-shell">
      <button className="skip-link" onClick={() => main.current?.focus()}>
        Skip to main content
      </button>
      <aside className="sidebar">
        <a className="brand" href="#/overview">
          <span className="brand-mark" aria-hidden="true">
            S
          </span>
          <span>
            <strong>Sentinel</strong>
            <small>Intelligent Web Security</small>
          </span>
        </a>
        <nav aria-label="Main">
          {navigation.map(({ page, label }) => (
            <a key={page} href={`#/${page}`} aria-current={route.page === page ? 'page' : undefined}>
              {label}
            </a>
          ))}
        </nav>
        <div className={`connection connection--${connection}`} role="status" aria-live="polite">
          <span className="connection-dot" aria-hidden="true" />
          {connectionLabels[connection]}
        </div>
      </aside>

      <main className="content" ref={main} tabIndex={-1}>
        <p className="mode-banner" role="note">
          <strong>Simulated data only.</strong> Results come from synthetic responses; no website is
          contacted.
          {system &&
            (system.simulation_mode
              ? ' Simulation mode is on for hosts ending in .test.'
              : ' Simulation mode is off, so new assessments are denied.')}
        </p>

        {route.page === 'overview' && <OverviewPage />}
        {route.page === 'targets' && <TargetsPage system={system} />}
        {route.page === 'findings' && <FindingsPage />}
        {route.page === 'reports' && <ReportsPage assessmentId={route.id} />}
        {route.page === 'system' && (
          <SystemPage
            system={system}
            error={error}
            loading={loading}
            onReload={() => void reload()}
          />
        )}
      </main>
    </div>
  )
}
