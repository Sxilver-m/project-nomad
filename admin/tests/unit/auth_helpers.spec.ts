import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { IncomingMessage } from 'node:http'

import {
  buildCertAuthConfig,
  extractCommonName,
  getCertificateIdentity,
  isTrustedProxy,
} from '../../app/services/auth/certificate_auth.js'
import { LoginThrottle } from '../../app/services/auth/login_throttle.js'
import { isPublicPath, safeNextPath, wantsJson } from '../../app/services/auth/public_paths.js'

function fakeReq(opts: {
  remoteAddress?: string
  headers?: Record<string, string | string[]>
  tls?: { authorized: boolean; cn?: string | string[] }
}): IncomingMessage {
  const socket: any = { remoteAddress: opts.remoteAddress }
  if (opts.tls) {
    socket.encrypted = true
    socket.authorized = opts.tls.authorized
    socket.getPeerCertificate = () => (opts.tls!.cn ? { subject: { CN: opts.tls!.cn } } : {})
  }
  return { socket, headers: opts.headers ?? {} } as unknown as IncomingMessage
}

test('extractCommonName handles RFC 2253, slash and escaped forms', () => {
  assert.equal(extractCommonName('CN=alice,OU=Ops,O=Nomad'), 'alice')
  assert.equal(extractCommonName('emailAddress=a@b.c,CN=alice.nomad,O=Nomad'), 'alice.nomad')
  assert.equal(extractCommonName('/C=FR/O=Nomad/CN=alice'), 'alice')
  assert.equal(extractCommonName('CN=Doe\\, John,O=Nomad'), 'Doe, John')
  assert.equal(extractCommonName('CN%3Dalice%2CO%3DNomad'), 'alice')
  assert.equal(extractCommonName('O=Nomad'), null)
  assert.equal(extractCommonName(''), null)
  assert.equal(extractCommonName(undefined), null)
})

test('isTrustedProxy matches exact IPs, CIDRs and IPv4-mapped IPv6', () => {
  assert.equal(isTrustedProxy('172.18.0.5', ['172.18.0.0/16']), true)
  assert.equal(isTrustedProxy('::ffff:172.18.0.5', ['172.18.0.5']), true)
  assert.equal(isTrustedProxy('192.168.1.20', ['172.18.0.0/16', '10.0.0.1']), false)
  assert.equal(isTrustedProxy('10.0.0.1', []), false)
  assert.equal(isTrustedProxy(undefined, ['10.0.0.1']), false)
  assert.equal(isTrustedProxy('10.0.0.1', ['not-an-ip']), false)
})

test('proxy mode trusts headers only from a trusted proxy with SUCCESS', () => {
  const config = buildCertAuthConfig({ mode: 'proxy', trustedProxies: '172.18.0.0/16' })
  const headers = { 'x-ssl-client-verify': 'SUCCESS', 'x-ssl-client-s-dn': 'CN=alice,O=Nomad' }

  assert.equal(getCertificateIdentity(fakeReq({ remoteAddress: '172.18.0.2', headers }), config), 'alice')
  // Forged headers from a LAN client are ignored.
  assert.equal(getCertificateIdentity(fakeReq({ remoteAddress: '192.168.1.50', headers }), config), null)
  // Verification failed at the proxy.
  assert.equal(
    getCertificateIdentity(
      fakeReq({ remoteAddress: '172.18.0.2', headers: { ...headers, 'x-ssl-client-verify': 'FAILED:expired' } }),
      config
    ),
    null
  )
  // Duplicated subject header is ambiguous → rejected.
  assert.equal(
    getCertificateIdentity(
      fakeReq({ remoteAddress: '172.18.0.2', headers: { ...headers, 'x-ssl-client-s-dn': ['CN=a', 'CN=b'] } }),
      config
    ),
    null
  )
})

test('proxy mode with no trusted proxy configured never authenticates', () => {
  const config = buildCertAuthConfig({ mode: 'proxy' })
  const headers = { 'x-ssl-client-verify': 'SUCCESS', 'x-ssl-client-s-dn': 'CN=alice' }
  assert.equal(getCertificateIdentity(fakeReq({ remoteAddress: '127.0.0.1', headers }), config), null)
})

test('tls mode needs an authorized peer certificate', () => {
  const config = buildCertAuthConfig({ mode: 'tls' })
  assert.equal(getCertificateIdentity(fakeReq({ tls: { authorized: true, cn: 'alice' } }), config), 'alice')
  assert.equal(getCertificateIdentity(fakeReq({ tls: { authorized: false, cn: 'alice' } }), config), null)
  assert.equal(getCertificateIdentity(fakeReq({}), config), null)
  // Headers are ignored in tls mode.
  const headers = { 'x-ssl-client-verify': 'SUCCESS', 'x-ssl-client-s-dn': 'CN=alice' }
  assert.equal(getCertificateIdentity(fakeReq({ remoteAddress: '127.0.0.1', headers }), config), null)
})

test('off mode never authenticates', () => {
  const config = buildCertAuthConfig({})
  assert.equal(config.mode, 'off')
  assert.equal(getCertificateIdentity(fakeReq({ tls: { authorized: true, cn: 'alice' } }), config), null)
})

test('LoginThrottle blocks after N failures and resets', () => {
  let now = 0
  const t = new LoginThrottle(3, 1000, () => now)
  t.recordFailure('ip')
  t.recordFailure('ip')
  assert.equal(t.retryAfter('ip'), 0)
  t.recordFailure('ip')
  assert.equal(t.retryAfter('ip'), 1000)
  now = 400
  assert.equal(t.retryAfter('ip'), 600)
  now = 1000
  assert.equal(t.retryAfter('ip'), 0)
  t.recordFailure('ip2')
  t.clear('ip2')
  assert.equal(t.retryAfter('ip2'), 0)
})

test('public paths are limited to login, setup and health', () => {
  assert.equal(isPublicPath('/login'), true)
  assert.equal(isPublicPath('/login?next=/settings'), true)
  assert.equal(isPublicPath('/setup/'), true)
  assert.equal(isPublicPath('/api/health'), true)
  assert.equal(isPublicPath('/'), false)
  assert.equal(isPublicPath('/api/system/services/custom'), false)
  assert.equal(isPublicPath('/login-something'), false)
  assert.equal(isPublicPath('/__transmit/events'), false)
})

test('safeNextPath blocks open redirects', () => {
  assert.equal(safeNextPath('/settings/system'), '/settings/system')
  assert.equal(safeNextPath('//evil.example'), '/')
  assert.equal(safeNextPath('/\\evil.example'), '/')
  assert.equal(safeNextPath('https://evil.example'), '/')
  assert.equal(safeNextPath('/login'), '/')
  assert.equal(safeNextPath(undefined), '/')
})

test('wantsJson detects API and XHR callers', () => {
  assert.equal(wantsJson('/api/system/info', {}), true)
  assert.equal(wantsJson('/__transmit/events', {}), true)
  assert.equal(wantsJson('/settings', { accept: 'text/html,application/xhtml+xml' }), false)
  assert.equal(wantsJson('/settings', { accept: 'application/json' }), true)
  assert.equal(wantsJson('/settings', { xRequestedWith: 'XMLHttpRequest' }), true)
})
