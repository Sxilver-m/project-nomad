import type { IncomingMessage } from 'node:http'
import type { TLSSocket } from 'node:tls'
import ipaddr from 'ipaddr.js'

/**
 * Client-certificate (mTLS) authentication.
 *
 * Two deployment shapes are supported:
 *
 * - `proxy`: a reverse proxy (nginx, Traefik, HAProxy…) terminates TLS, verifies the client
 *   certificate against its CA and forwards the result in headers. Headers are only trusted
 *   when the TCP peer is one of AUTH_CERT_TRUSTED_PROXIES, so a LAN client cannot forge them.
 *   The proxy MUST overwrite (not append to) those headers on every request.
 * - `tls`: NOMAD serves HTTPS itself (TLS_CERT_PATH/TLS_KEY_PATH) and asks for a client
 *   certificate verified against TLS_CLIENT_CA_PATH. Only certificates Node marked as
 *   `authorized` (chain valid against that CA) are accepted.
 *
 * Either way the certificate's Common Name (CN) is returned and matched against
 * `users.certificate_subject`.
 */

export type CertAuthMode = 'off' | 'proxy' | 'tls'

export interface CertAuthConfig {
  mode: CertAuthMode
  trustedProxies: string[]
  verifyHeader: string
  subjectHeader: string
}

export const DEFAULT_VERIFY_HEADER = 'x-ssl-client-verify'
export const DEFAULT_SUBJECT_HEADER = 'x-ssl-client-s-dn'

export function buildCertAuthConfig(env: {
  mode?: CertAuthMode
  trustedProxies?: string
  verifyHeader?: string
  subjectHeader?: string
}): CertAuthConfig {
  return {
    mode: env.mode ?? 'off',
    trustedProxies: (env.trustedProxies ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    verifyHeader: (env.verifyHeader || DEFAULT_VERIFY_HEADER).toLowerCase(),
    subjectHeader: (env.subjectHeader || DEFAULT_SUBJECT_HEADER).toLowerCase(),
  }
}

/**
 * Extract the CN from a subject DN. Handles RFC 2253/4514 (`CN=alice,O=Org`, as nginx's
 * `$ssl_client_s_dn` emits), the legacy OpenSSL slash form (`/C=FR/O=Org/CN=alice`) and
 * escaped separators (`CN=Doe\, John`). When several CNs exist the most specific is used:
 * the first in RFC 2253 order, the last in slash order.
 */
export function extractCommonName(subject: string | null | undefined): string | null {
  if (!subject) return null
  let dn = subject.trim()
  if (!dn) return null
  try {
    // Some proxies URL-encode the DN (e.g. Traefik's pass-tls-client-cert info).
    if (/%[0-9a-f]{2}/i.test(dn)) dn = decodeURIComponent(dn)
  } catch {
    // keep raw value
  }

  const slashForm = dn.startsWith('/')
  const parts = slashForm ? splitUnescaped(dn.slice(1), '/') : splitUnescaped(dn, ',')
  const cns = parts
    .map((p) => p.trim())
    .filter((p) => /^cn\s*=/i.test(p))
    .map((p) => unescapeDnValue(p.replace(/^cn\s*=\s*/i, '')).trim())
    .filter(Boolean)
  if (!cns.length) return null
  return slashForm ? cns[cns.length - 1] : cns[0]
}

function splitUnescaped(input: string, sep: string): string[] {
  const out: string[] = []
  let cur = ''
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]
    if (ch === '\\' && i + 1 < input.length) {
      cur += ch + input[i + 1]
      i++
      continue
    }
    if (ch === sep) {
      out.push(cur)
      cur = ''
      continue
    }
    cur += ch
  }
  out.push(cur)
  return out
}

function unescapeDnValue(v: string): string {
  return v.replace(/^"(.*)"$/, '$1').replace(/\\(.)/g, '$1')
}

/** True when `address` matches one of the configured IPs or CIDR ranges. */
export function isTrustedProxy(address: string | undefined, trusted: string[]): boolean {
  if (!address || !trusted.length) return false
  let addr: ipaddr.IPv4 | ipaddr.IPv6
  try {
    addr = ipaddr.process(address)
  } catch {
    return false
  }
  return trusted.some((entry) => {
    try {
      if (entry.includes('/')) {
        const [range, bits] = ipaddr.parseCIDR(entry)
        const normalizedRange =
          range.kind() === 'ipv6' && (range as ipaddr.IPv6).isIPv4MappedAddress()
            ? (range as ipaddr.IPv6).toIPv4Address()
            : range
        return addr.kind() === normalizedRange.kind() && addr.match([normalizedRange, bits] as any)
      }
      return ipaddr.process(entry).toString() === addr.toString()
    } catch {
      return false
    }
  })
}

function headerValue(req: IncomingMessage, name: string): string | undefined {
  const raw = req.headers[name]
  if (Array.isArray(raw)) return raw.length === 1 ? raw[0] : undefined // ambiguous → reject
  return raw
}

/**
 * Return the verified client certificate's CN for this request, or null when certificate
 * authentication is off, not applicable, or the certificate is missing/invalid.
 */
export function getCertificateIdentity(req: IncomingMessage, config: CertAuthConfig): string | null {
  if (config.mode === 'tls') {
    const socket = req.socket as TLSSocket
    if (!socket || !(socket as any).encrypted || !socket.authorized) return null
    const cert = socket.getPeerCertificate?.()
    if (!cert || !cert.subject) return null
    const cn = (cert.subject as any).CN
    const value = Array.isArray(cn) ? cn[0] : cn
    return typeof value === 'string' && value.trim() ? value.trim() : null
  }

  if (config.mode === 'proxy') {
    if (!isTrustedProxy(req.socket?.remoteAddress, config.trustedProxies)) return null
    const verify = headerValue(req, config.verifyHeader)
    if (!verify || verify.trim().toUpperCase() !== 'SUCCESS') return null
    return extractCommonName(headerValue(req, config.subjectHeader))
  }

  return null
}
