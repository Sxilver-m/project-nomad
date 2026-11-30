import env from '#start/env'
import { defineConfig, stores } from '@adonisjs/session'

/**
 * Sessions back the admin login (see config/auth.ts) and Shield's CSRF secret.
 *
 * The cookie store keeps the session encrypted with APP_KEY inside the cookie itself, so no
 * server-side storage is needed. `secure` defaults to false because most NOMAD installs are
 * reached over plain HTTP on a LAN; set SESSION_SECURE_COOKIE=true when serving over HTTPS.
 */
const sessionConfig = defineConfig({
  enabled: true,
  cookieName: 'nomad-session',
  clearWithBrowser: false,
  age: env.get('SESSION_MAX_AGE', '7d'),
  cookie: {
    path: '/',
    httpOnly: true,
    secure: env.get('SESSION_SECURE_COOKIE', false),
    sameSite: 'lax',
  },
  store: 'cookie',
  stores: {
    cookie: stores.cookie(),
  },
})

export default sessionConfig
