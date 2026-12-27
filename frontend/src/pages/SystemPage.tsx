import type { LocalLab, SystemInfo } from '../api'
import { ErrorNotice, PageHeader, SeverityBadge } from '../components'

type Capability = {
  name: string
  state: 'Available' | 'Simulated' | 'On' | 'Off' | 'Not available'
  detail: string
}

const SQL_INJECTION_PROFILE = 'juice-shop-sqli-1'

/** "On" means that the setting allows the test, not that it was ever run. */
function localLabSqlInjection(lab: LocalLab | null): Capability {
  const name = 'SQL injection test in the local lab'
  if (lab?.profile === SQL_INJECTION_PROFILE) {
    return {
      name,
      state: 'On',
      detail:
        `Profile ${lab.profile} is active. An approved run sends the fixed test input listed below ` +
        `to one search field of ${lab.application}. XSS is not tested. This setting is not a test result.`,
    }
  }
  return {
    name,
    state: 'Off',
    detail:
      (lab ? `Active profile: ${lab.profile}. Local lab assessments do not test for SQL injection. ` : '') +
      `Available only with the local lab and its separate profile ${SQL_INJECTION_PROFILE}.`,
  }
}

function capabilities(system: SystemInfo): Capability[] {
  return [
    {
      name: 'Targets, assessments and stored results',
      state: 'Available',
      detail: 'Saved in the local SQLite database.',
    },
    {
      name: 'Detection rules and reports',
      state: 'Available',
      detail: 'Fixed rules, with Markdown and JSON export. No AI model is used.',
    },
    {
      name: 'Simulated responses',
      state: 'Simulated',
      detail: `Supplied by ${system.transport}. Simulated assessments contact no target.`,
    },
    {
      name: 'Local lab assessments',
      state: system.local_lab ? 'On' : 'Off',
      detail: system.local_lab
        ? `Each approved run can contact ${system.local_lab.application} at ${system.local_lab.origin} and nothing else.`
        : 'No application is contacted.',
    },
    {
      name: 'SQL injection and XSS checks',
      state: system.simulation_mode ? 'Simulated' : 'Off',
      detail: system.simulation_mode
        ? 'Read synthetic pages for the examples below. They test no real application.'
        : 'These simulated checks run only in simulation mode. They test no real application.',
    },
    localLabSqlInjection(system.local_lab),
    {
      name: 'Simulation mode',
      state: system.simulation_mode ? 'On' : 'Off',
      detail: system.simulation_mode
        ? 'Hosts ending in .test get a 60-second approval. All other simulated assessments are denied.'
        : 'New simulated assessments are denied because no approval exists for them.',
    },
    {
      name: 'Live website scanning',
      state: system.live_scanning_available ? 'Available' : 'Not available',
      detail: 'Websites and other computers cannot be assessed.',
    },
    {
      name: 'User accounts and roles',
      state: 'Not available',
      detail: 'Run this system on a trusted local machine only.',
    },
  ]
}

export function SystemPage({
  system,
  error,
  loading,
  onReload,
}: {
  system: SystemInfo | null
  error: string
  loading: boolean
  onReload: () => void
}) {
  return (
    <>
      <PageHeader
        title="System"
        description="What this installation can do and how it is configured. These settings are read-only."
      >
        <button className="button button--quiet" onClick={onReload} disabled={loading}>
          Refresh
        </button>
      </PageHeader>
      {error && <ErrorNotice message={error} onRetry={onReload} />}
      {!system && !error && <p className="state-message">Loading system information…</p>}
      {system && (
        <>
          <section className="panel" aria-labelledby="capabilities-heading">
            <h2 id="capabilities-heading">Capabilities</h2>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Capability</th>
                    <th scope="col">State</th>
                    <th scope="col">Details</th>
                  </tr>
                </thead>
                <tbody>
                  {capabilities(system).map((item) => (
                    <tr key={item.name}>
                      <td>
                        <strong>{item.name}</strong>
                      </td>
                      <td>
                        <span
                          className={`capability capability--${item.state.toLowerCase().replace(' ', '-')}`}
                        >
                          {item.state}
                        </span>
                      </td>
                      <td>{item.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <div className="two-columns">
            <section className="panel" aria-labelledby="configuration-heading">
              <h2 id="configuration-heading">Configuration</h2>
              <dl className="report-facts">
                <div>
                  <dt>Environment</dt>
                  <dd>{system.environment}</dd>
                </div>
                <div>
                  <dt>Database</dt>
                  <dd>{system.database_available ? 'Connected' : 'Unavailable'}</dd>
                </div>
                <div>
                  <dt>Simulation mode</dt>
                  <dd>{system.simulation_mode ? 'On' : 'Off'}</dd>
                </div>
                <div>
                  <dt>Local lab address</dt>
                  <dd>{system.local_lab?.origin ?? 'Not set'}</dd>
                </div>
              </dl>
              <p className="field-hint">
                To change simulation mode, set <code>SIMULATION_MODE</code> and restart the backend.
              </p>
            </section>
            <section className="panel" aria-labelledby="rules-heading">
              <h2 id="rules-heading">Detection rules</h2>
              <ul className="rule-list">
                {system.rules.map((rule) => (
                  <li key={rule.rule_id}>
                    <span>
                      <strong>{rule.title}</strong>
                      <code>{rule.rule_id}</code>
                    </span>
                    <SeverityBadge severity={rule.severity} />
                  </li>
                ))}
              </ul>
            </section>
          </div>

          {system.local_lab && (
            <section className="panel" aria-labelledby="lab-heading">
              <h2 id="lab-heading">Local lab limits</h2>
              <p className="field-hint">
                Each run needs its own approval, which works once within{' '}
                {Math.round(system.local_lab.approval_seconds / 60)} minutes. A run can send at most{' '}
                {system.local_lab.max_requests} requests, chosen from this fixed list:
              </p>
              <ul className="rule-list">
                {system.local_lab.requests.map((request) => (
                  <li key={request}>
                    <code>{request}</code>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {system.simulation_targets.length > 0 && (
            <section className="panel" aria-labelledby="examples-heading">
              <h2 id="examples-heading">Simulated examples</h2>
              <p className="field-hint">
                Each address returns a fixed synthetic response. Any other .test host returns a
                default response that omits several headers, and its SQL injection and XSS checks are
                inconclusive.
              </p>
              <ul className="rule-list">
                {system.simulation_targets.map((item) => (
                  <li key={item.url}>
                    <span>
                      <code>{item.url}</code>
                      {item.description}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}
    </>
  )
}
