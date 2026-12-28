import { useCallback, useEffect, useRef, useState } from 'react'
import { errorMessage } from './format'

export const POLL_INTERVAL_MS = 2000

/** Calls `callback` every two seconds while `active`, never overlapping calls. */
export function usePolling(callback: () => Promise<void>, active: boolean) {
  const latest = useRef(callback)
  useEffect(() => {
    latest.current = callback
  })

  useEffect(() => {
    if (!active) return
    let busy = false
    const intervalId = window.setInterval(() => {
      if (busy) return
      busy = true
      void latest.current().finally(() => {
        busy = false
      })
    }, POLL_INTERVAL_MS)
    return () => window.clearInterval(intervalId)
  }, [active])
}

/**
 * Loads data for a page. Only the newest request may update state, and data
 * that is already shown stays visible when a refresh fails.
 * `load` must be a stable function.
 */
export function useLoad<T>(load: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const sequence = useRef(0)

  const refresh = useCallback(async () => {
    const current = ++sequence.current
    try {
      const result = await load()
      if (current !== sequence.current) return
      setData(result)
      setError('')
    } catch (err) {
      if (current === sequence.current) setError(errorMessage(err))
    } finally {
      if (current === sequence.current) setLoading(false)
    }
  }, [load])

  const reload = useCallback(async () => {
    setLoading(true)
    await refresh()
  }, [refresh])

  useEffect(() => {
    setData(null)
    setError('')
    void reload()
    return () => {
      sequence.current += 1
    }
  }, [reload])

  return { data, error, loading, reload, refresh }
}

export type Route = {
  page: 'overview' | 'targets' | 'findings' | 'reports' | 'system' | 'knowledge'
  id: number | null
}

export function parseRoute(hash: string): Route {
  const [page, id] = hash.replace(/^#\/?/, '').split('/')
  switch (page) {
    case 'targets':
    case 'findings':
    case 'system':
    case 'knowledge':
      return { page, id: null }
    case 'reports':
      return { page, id: id && /^[1-9]\d*$/.test(id) ? Number(id) : null }
    default:
      return { page: 'overview', id: null }
  }
}

export function useRoute(): Route {
  const [hash, setHash] = useState(window.location.hash)
  useEffect(() => {
    const update = () => setHash(window.location.hash)
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])
  return parseRoute(hash)
}
