import type { HttpContext } from '@adonisjs/core/http'
import logger from '@adonisjs/core/services/logger'
import { errors as vineErrors } from '@vinejs/vine'
import { DateTime } from 'luxon'
import User from '#models/user'
import { loginValidator, setupValidator } from '#validators/auth'
import {
  getCertAuthConfig,
  hasAnyAdmin,
  isPasswordLoginEnabled,
  markAdminExists,
  resolveAdmin,
} from '#services/auth/auth_service'
import { loginThrottle } from '#services/auth/login_throttle'
import { safeNextPath } from '#services/auth/public_paths'

function loginPageProps(extra: Record<string, unknown> = {}) {
  return {
    passwordLoginEnabled: isPasswordLoginEnabled(),
    certificateLoginEnabled: getCertAuthConfig().mode !== 'off',
    ...extra,
  }
}

export default class AuthController {
  async showLogin({ inertia, request, response }: HttpContext) {
    if (!(await hasAnyAdmin())) return response.redirect('/setup')
    return inertia.render('auth/login', loginPageProps({ next: safeNextPath(request.input('next')) }))
  }

  async login(ctx: HttpContext) {
    const { request, inertia, auth } = ctx
    const next = safeNextPath(request.input('next'))
    const render = (error: string) => inertia.render('auth/login', loginPageProps({ next, error }))

    if (!isPasswordLoginEnabled()) return render('Password login is disabled on this NOMAD.')

    const key = `login:${request.ip()}`
    const wait = loginThrottle.retryAfter(key)
    if (wait > 0) {
      return render(`Too many failed attempts. Try again in ${Math.ceil(wait / 60000)} minute(s).`)
    }

    let payload
    try {
      payload = await request.validateUsing(loginValidator)
    } catch (error) {
      if (error instanceof vineErrors.E_VALIDATION_ERROR) return render('Enter a username and password.')
      throw error
    }

    try {
      const user = await User.verifyCredentials(payload.username, payload.password)
      loginThrottle.clear(key)
      await auth.use('web').login(user)
      user.last_login_at = DateTime.now()
      await user.save()
      logger.info(`[Auth] "${user.username}" logged in from ${request.ip()}`)
      return inertia.location(next)
    } catch (error) {
      loginThrottle.recordFailure(key)
      logger.warn(`[Auth] Failed login for "${payload.username}" from ${request.ip()}`)
      return render('Invalid username or password.')
    }
  }

  async showSetup({ inertia, response }: HttpContext) {
    if (await hasAnyAdmin()) return response.redirect('/login')
    return inertia.render('auth/setup', {})
  }

  /**
   * First-run account creation. Only possible while no admin exists; afterwards admins are
   * managed with `node ace auth:user`.
   */
  async setup({ request, inertia, auth, response }: HttpContext) {
    if (await hasAnyAdmin()) return response.redirect('/login')

    let payload
    try {
      payload = await request.validateUsing(setupValidator)
    } catch (error) {
      if (error instanceof vineErrors.E_VALIDATION_ERROR) {
        return inertia.render('auth/setup', {
          error:
            'Use 3–64 letters, digits, dots, dashes or underscores for the username, and a password of at least 12 characters typed twice the same.',
        })
      }
      throw error
    }

    // Re-check right before the insert to narrow the race between two first-run submissions.
    if (await hasAnyAdmin()) return response.redirect('/login')
    const user = await User.create({ username: payload.username, password: payload.password })
    markAdminExists()
    await auth.use('web').login(user)
    logger.info(`[Auth] Initial admin "${user.username}" created from ${request.ip()}`)
    return inertia.location('/')
  }

  async logout({ auth, response, request }: HttpContext) {
    await auth.use('web').logout()
    if (request.header('x-inertia')) return response.status(409).header('X-Inertia-Location', '/login').send('')
    return response.redirect('/login')
  }

  /** Who am I — handy for scripts and for checking certificate setups. */
  async me(ctx: HttpContext) {
    const admin = ctx.admin ?? (await resolveAdmin(ctx))
    if (!admin) return ctx.response.status(401).send({ error: 'Authentication required' })
    return { username: admin.user.username, method: admin.method }
  }
}
