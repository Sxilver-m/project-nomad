import type { HttpContext } from '@adonisjs/core/http'
import type { NextFn } from '@adonisjs/core/types/http'
import { hasAnyAdmin, resolveAdmin } from '#services/auth/auth_service'
import { isPublicPath, wantsJson } from '#services/auth/public_paths'

/**
 * Router-level guard: every routed request needs an authenticated admin, except the few
 * public paths in public_paths.ts. It runs for all routes (pages, /api/*, Transmit), so new
 * routes are protected by default.
 */
export default class RequireAuthMiddleware {
  async handle(ctx: HttpContext, next: NextFn) {
    const pathname = ctx.request.url()
    if (isPublicPath(pathname)) return next()

    const admin = await resolveAdmin(ctx)
    if (admin) {
      ctx.admin = admin
      return next()
    }

    const json = wantsJson(pathname, {
      accept: ctx.request.header('accept'),
      xRequestedWith: ctx.request.header('x-requested-with'),
    })
    // Inertia visits are XHRs with X-Inertia; they get a 409 + location so the browser does a
    // full navigation to the login page.
    const target = (await hasAnyAdmin())
      ? `/login?next=${encodeURIComponent(ctx.request.url(true))}`
      : '/setup'

    if (ctx.request.header('x-inertia')) {
      return ctx.response.status(409).header('X-Inertia-Location', target).send('')
    }
    if (json) {
      return ctx.response.status(401).send({ error: 'Authentication required' })
    }
    return ctx.response.redirect(target)
  }
}
