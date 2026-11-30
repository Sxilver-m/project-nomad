/**
 * Routes reachable without logging in. Everything else served by the router requires an
 * authenticated admin (RequireAuthMiddleware). Keep this list minimal.
 */
const PUBLIC_EXACT = new Set(['/login', '/setup', '/api/health'])

export function isPublicPath(pathname: string): boolean {
  const path = pathname.split('?')[0].replace(/\/+$/, '') || '/'
  return PUBLIC_EXACT.has(path)
}

/** Requests that expect JSON (API, Transmit, fetch/XHR) get a 401 instead of a redirect. */
export function wantsJson(pathname: string, headers: { accept?: string; xRequestedWith?: string }): boolean {
  if (pathname.startsWith('/api/') || pathname.startsWith('/__transmit/')) return true
  if (headers.xRequestedWith?.toLowerCase() === 'xmlhttprequest') return true
  const accept = headers.accept ?? ''
  return accept.includes('application/json') && !accept.includes('text/html')
}

/**
 * Sanitize a post-login redirect target: same-origin absolute paths only, so `?next=` can't
 * be turned into an open redirect (`//evil.com`, `/\evil.com`, `https://…`).
 */
export function safeNextPath(next: unknown): string {
  if (typeof next !== 'string' || !next.startsWith('/')) return '/'
  if (next.startsWith('//') || next.startsWith('/\\') || /[\r\n]/.test(next)) return '/'
  if (isPublicPath(next)) return '/'
  return next
}
