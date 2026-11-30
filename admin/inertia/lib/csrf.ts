/**
 * CSRF support for requests not made through axios.
 *
 * Shield (config/shield.ts) rejects state-changing requests without a valid token. Axios —
 * used by Inertia and by lib/api.ts — already copies the XSRF-TOKEN cookie into the
 * X-XSRF-TOKEN header for same-origin requests. This module does the same for `fetch`
 * (raw fetch calls, the Transmit client) and exposes the header for other clients (Uppy).
 */

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export function readXsrfToken(): string | null {
  const match = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]*)/)
  // Sent as-is: the server URL-decodes the header itself.
  return match ? match[1] : null
}

export function csrfHeaders(): Record<string, string> {
  const token = readXsrfToken()
  return token ? { 'X-XSRF-TOKEN': token } : {}
}

function isSameOrigin(url: string): boolean {
  try {
    return new URL(url, window.location.href).origin === window.location.origin
  } catch {
    return false
  }
}

let installed = false
export function installFetchCsrf() {
  if (installed || typeof window === 'undefined' || !window.fetch) return
  installed = true
  const originalFetch = window.fetch.bind(window)

  window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
    const url = input instanceof Request ? input.url : String(input)
    const token = UNSAFE_METHODS.has(method) && isSameOrigin(url) ? readXsrfToken() : null
    if (!token) return originalFetch(input, init)

    if (input instanceof Request && !init) {
      if (!input.headers.has('X-XSRF-TOKEN')) input.headers.set('X-XSRF-TOKEN', token)
      return originalFetch(input)
    }
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined))
    if (!headers.has('X-XSRF-TOKEN')) headers.set('X-XSRF-TOKEN', token)
    return originalFetch(input, { ...init, headers })
  }
}
