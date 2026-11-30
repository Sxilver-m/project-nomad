import env from '#start/env'
import User from '#models/user'
import type { HttpContext } from '@adonisjs/core/http'
// Pulls the guard typings (Authenticators augmentation) into every TS project that reaches here,
// including the frontend one via config/inertia.ts.
import type {} from '#config/auth'
import { buildCertAuthConfig, getCertificateIdentity, type CertAuthConfig } from './certificate_auth.js'

export type AuthMethod = 'password' | 'certificate'

/** Kept structural (not `User`) so augmenting HttpContext doesn't create a type cycle with the auth guard. */
export interface AdminIdentity {
  id: number
  username: string
}

export interface AuthenticatedAdmin {
  user: AdminIdentity
  method: AuthMethod
}

declare module '@adonisjs/core/http' {
  interface HttpContext {
    /** Set by RequireAuthMiddleware on every authenticated request. */
    admin?: AuthenticatedAdmin
  }
}

let certConfig: CertAuthConfig | null = null
export function getCertAuthConfig(): CertAuthConfig {
  if (!certConfig) {
    certConfig = buildCertAuthConfig({
      mode: env.get('AUTH_CERT_MODE'),
      trustedProxies: env.get('AUTH_CERT_TRUSTED_PROXIES'),
      verifyHeader: env.get('AUTH_CERT_HEADER_VERIFY'),
      subjectHeader: env.get('AUTH_CERT_HEADER_SUBJECT'),
    })
  }
  return certConfig
}

export function isPasswordLoginEnabled(): boolean {
  return env.get('AUTH_PASSWORD_LOGIN', true)
}

// Once an admin exists it can never "un-exist" from the app's point of view (deleting the last
// user is only possible from the database), so a positive answer is cached for the process.
let hasAdminCache = false
export async function hasAnyAdmin(): Promise<boolean> {
  if (hasAdminCache) return true
  const row = await User.query().select('id').first()
  hasAdminCache = !!row
  return hasAdminCache
}
export function markAdminExists() {
  hasAdminCache = true
}

/** Resolve the admin behind this request: session first, then client certificate. */
export async function resolveAdmin(ctx: HttpContext): Promise<AuthenticatedAdmin | null> {
  const guard = ctx.auth.use('web')
  if (await guard.check()) {
    return { user: guard.user!, method: 'password' }
  }

  const config = getCertAuthConfig()
  if (config.mode !== 'off') {
    const cn = getCertificateIdentity(ctx.request.request, config)
    if (cn) {
      const user = await User.findBy('certificate_subject', cn)
      if (user) return { user, method: 'certificate' }
    }
  }
  return null
}
