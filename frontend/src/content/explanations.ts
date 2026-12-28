/**
 * Plain-language explanations of findings, for a reader without a security
 * background. Static, human-authored copy keyed by rule id — no model generates
 * it, and it describes the kind of weakness a rule looks for, not any one result.
 * It mirrors the backend's reporting/explanations.py so the on-screen report and
 * the exported PDF tell the same story.
 */

export type PlainExplanation = {
  means: string
  couldCause: string
  whyMatters: string
}

const GENERIC: PlainExplanation = {
  means:
    'This check looked at how the application is configured or how it responds and noted something worth a closer look.',
  couldCause:
    'Depending on the details, a weakness like this can make other attacks easier or expose information that should stay private.',
  whyMatters:
    'Small configuration gaps are often the first step an attacker uses, so they are worth understanding and, where confirmed, fixing.',
}

const EXPLANATIONS: Record<string, PlainExplanation> = {
  'WEB-TRANSPORT-001': {
    means:
      'The connection to the site is not fully protected in transit. Traffic can travel without the strong, enforced encryption that keeps it private.',
    couldCause:
      'Someone on the same network — for example on shared public Wi-Fi — could read or tamper with the data as it travels, including passwords or session cookies.',
    whyMatters:
      'Encryption in transit is the basic lock on the front door of a web app. Without it enforced, everything built on top is easier to undermine.',
  },
  'WEB-HEADER-001': {
    means:
      'A recommended safety instruction (a security header) that the server can send to the browser is missing or weak.',
    couldCause:
      'The browser misses an extra hint that would help it block certain abuses, so a mistake elsewhere in the app is more likely to turn into a real problem.',
    whyMatters:
      'Security headers are cheap, defence-in-depth guardrails. On their own they are not a breach, but they make many common attacks harder.',
  },
  'WEB-HEADER-002': {
    means:
      'The site does not send a Content-Security-Policy, the rule that tells the browser which scripts and resources are allowed to run.',
    couldCause:
      'If an attacker manages to inject a script into a page, the browser has no policy telling it to refuse, so the malicious script can run freely.',
    whyMatters:
      'A Content-Security-Policy is one of the strongest defences against cross-site scripting. Its absence removes an important safety net.',
  },
  'WEB-HEADER-003': {
    means:
      'A security header meant to limit how the site can be embedded, or how the browser guesses content types, is missing or too permissive.',
    couldCause:
      'The page could be embedded by a hostile site to trick users, or the browser could treat a file as something more dangerous than intended.',
    whyMatters:
      'These headers close off well-known tricks like clickjacking and content sniffing, so setting them correctly removes easy avenues of attack.',
  },
  'WEB-HEADER-004': {
    means:
      'A security header that hardens the browser’s behaviour is missing or set to a weaker value than recommended.',
    couldCause:
      'The browser applies fewer protections than it could, leaving a little more room for an attacker to exploit another weakness.',
    whyMatters:
      'Hardening headers are quick to add and reduce the damage if something else goes wrong, which is why they are considered good practice.',
  },
  'WEB-SQLI-001': {
    means:
      'The application appears to build a database query directly from text a user typed, instead of keeping the data and the query instructions separate.',
    couldCause:
      'A crafted input could change what the database does — reading records that should be private, bypassing a login, or altering or deleting data.',
    whyMatters:
      'SQL injection is one of the most serious and long-standing web weaknesses, because it can expose or damage the data the whole application is built on.',
  },
  'WEB-XSS-001': {
    means:
      'The application let user-supplied input become active code running in the browser, instead of being shown as harmless text. How a confirmed result is established depends on the mode: in simulated mode it is confirmed from built-in synthetic responses, whereas in local laboratory mode it is confirmed only when a real headless browser is observed executing the injected script — reflection of the input alone is never enough there.',
    couldCause:
      'An attacker could craft a link or input that runs their script in another user’s browser — stealing their session, acting as them, or defacing the page they see.',
    whyMatters:
      'Cross-site scripting turns a trusted page into a delivery vehicle for an attacker’s code, which is why confirmed cases are treated seriously.',
  },
}

export function plainExplanation(ruleId: string): PlainExplanation {
  return EXPLANATIONS[ruleId?.trim()] ?? GENERIC
}
