import type { MouseEvent } from 'react'
import { PageHeader } from '../components'

type Topic = {
  id: string
  term: string
  body: string
  example: string
}

const topics: Topic[] = [
  {
    id: 'http-https',
    term: 'HTTP versus HTTPS',
    body: 'HTTP is the language browsers and web servers use to talk. On its own it travels in the clear, so anyone between you and the site can read or change it. HTTPS is the same language wrapped in encryption, so the conversation stays private and unaltered.',
    example: 'A login form on http:// sends your password as readable text across the network. The same form on https:// scrambles it, so a snooper on the Wi-Fi sees only noise.',
  },
  {
    id: 'security-headers',
    term: 'Security headers',
    body: 'Along with each page, a server can send short instructions called headers. Security headers ask the browser to switch on extra protections. They do not fix a bug by themselves, but they make many attacks harder to pull off.',
    example: 'A header like Strict-Transport-Security tells the browser “always use HTTPS for this site”, so a user is not quietly downgraded to an unencrypted connection.',
  },
  {
    id: 'csp',
    term: 'Content Security Policy (CSP)',
    body: 'A Content-Security-Policy is a header that lists which scripts, styles and images a page is allowed to load, and from where. If something not on the list tries to run, the browser blocks it.',
    example: "With default-src 'self', a page will run its own scripts but refuse a script an attacker managed to inject from another site — a strong defence against cross-site scripting.",
  },
  {
    id: 'sql-injection',
    term: 'SQL injection',
    body: 'Websites store data in a database and ask for it using queries. SQL injection happens when user input is pasted straight into a query, so the input can change what the query does instead of being treated as plain data.',
    example: "Typing ' OR '1'='1 into a login box can, on a vulnerable site, turn “find this user” into “find any user”, letting someone log in without a real password.",
  },
  {
    id: 'xss',
    term: 'Cross-site scripting (XSS)',
    body: 'XSS is when a site shows user input as part of a page without neutralising it, so the input runs as code in other people’s browsers. The attacker’s script then acts with the trust the user placed in that site.',
    example: 'If a search box echoes your words back into the page unescaped, a crafted search term containing a script could run in the browser of anyone who opens the link.',
  },
  {
    id: 'vulnerability',
    term: 'Vulnerability',
    body: 'A vulnerability is a weakness in a system that someone could misuse to cause harm. It is a possibility, not an event — the door is unlocked, whether or not anyone has walked through it.',
    example: 'A missing Content-Security-Policy is a vulnerability: it does not mean the site has been attacked, only that one class of attack would be easier.',
  },
  {
    id: 'finding',
    term: 'Finding',
    body: 'A finding is a single result that Sentinel recorded about the target: something a check observed and judged worth reporting. Each finding has a title, a category, evidence, and a classification.',
    example: 'A finding titled “Missing Content-Security-Policy” records that a particular page did not send that header during this assessment.',
  },
  {
    id: 'evidence',
    term: 'Evidence',
    body: 'Evidence is the concrete observation behind a finding — the actual thing the check saw. Sentinel keeps the raw evidence so a finding can be understood and verified, rather than taken on trust.',
    example: 'For an executed cross-site scripting check, the evidence is the unique marker the test script sent back, proving the script really ran.',
  },
  {
    id: 'cvss',
    term: 'CVSS',
    body: 'CVSS (Common Vulnerability Scoring System) is a standard way to rate how serious a weakness is, from 0 to 10, with a short “vector” describing the assumptions behind the number. Sentinel shows CVSS as a scenario-based estimate derived from each rule, not a measurement of your exact target.',
    example: 'A reflected XSS might be estimated at 6.1 (Medium) with a vector such as AV:N/AC:L/PR:N/UI:R — network-reachable, low complexity, needs a user to click.',
  },
  {
    id: 'severity-confidence',
    term: 'Severity versus confidence',
    body: 'Severity is about impact: how bad it would be if the weakness were real. Confidence is about certainty: how sure the check is that it found something. They are separate — a serious issue can be low-confidence, and a sure observation can be low-severity.',
    example: 'A confirmed missing header is high-confidence but low-severity. A hint of SQL injection might be high-severity but only medium-confidence until reviewed by hand.',
  },
  {
    id: 'classifications',
    term: 'Confirmed, potential and inconclusive',
    body: 'Sentinel labels each finding by how far the evidence goes. Confirmed means the evidence shows the weakness. Potential means there are signs but no proof, so a person should review it. Inconclusive means the evidence was not enough to decide either way.',
    example: 'An executed XSS with a returned marker is Confirmed. A suspicious but ambiguous response is Potential. A check that could not gather usable evidence is Inconclusive.',
  },
  {
    id: 'modes',
    term: 'Simulation versus live local laboratory testing',
    body: 'Sentinel runs in two clearly separated modes. Simulated assessments read built-in synthetic responses and never contact any real site. Local laboratory assessments, after an explicit one-time approval, contact only one pre-configured application running on this computer. Sentinel is not a general website scanner.',
    example: 'A simulated assessment of example.test uses canned data. A local lab assessment can send a fixed, approved request to the one lab application at its loopback address — and nothing else.',
  },
  {
    id: 'performed-not-evaluated',
    term: 'Checks performed versus checks not evaluated',
    body: 'A report separates what was actually examined from what was not. “Checks performed” are the checks that ran and produced results. “Checks not evaluated” are the things this assessment did not test — which is not the same as a clean pass.',
    example: 'A header-only assessment lists header checks as performed and clearly marks SQL injection and browser-based XSS as not evaluated, so an empty result is never mistaken for “safe”.',
  },
]

export function KnowledgePage() {
  return (
    <>
      <PageHeader
        title="Security Knowledge"
        description="Plain-language explanations of the web-security ideas behind Sentinel’s checks and reports. No prior security background needed."
      />

      <nav className="panel knowledge-toc" aria-label="Topics">
        <h2>Topics</h2>
        <ul>
          {topics.map((topic) => (
            <li key={topic.id}>
              <a href={`#/knowledge/${topic.id}`} onClick={(e) => scrollToTopic(e, topic.id)}>
                {topic.term}
              </a>
            </li>
          ))}
        </ul>
      </nav>

      <section className="knowledge-grid" aria-label="Explanations">
        {topics.map((topic) => (
          <article id={topic.id} className="panel knowledge-card" key={topic.id}>
            <h2>{topic.term}</h2>
            <p>{topic.body}</p>
            <div className="knowledge-card__example">
              <span className="knowledge-card__example-label">Example</span>
              <p>{topic.example}</p>
            </div>
          </article>
        ))}
      </section>
    </>
  )
}

function scrollToTopic(event: MouseEvent<HTMLAnchorElement>, id: string) {
  const target = document.getElementById(id)
  if (target) {
    event.preventDefault()
    target.scrollIntoView({ behavior: 'smooth', block: 'start' })
    target.focus?.()
  }
}
