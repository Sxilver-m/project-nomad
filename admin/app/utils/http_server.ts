import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'

type Handler = (req: IncomingMessage, res: ServerResponse) => any

/**
 * Build the Node server AdonisJS listens on.
 *
 * Plain HTTP by default (unchanged behaviour). When TLS_CERT_PATH and TLS_KEY_PATH are set,
 * serve HTTPS; when TLS_CLIENT_CA_PATH is also set, ask browsers for a client certificate
 * verified against that CA. `rejectUnauthorized` stays false so password logins keep working
 * without a certificate — whether a certificate is good enough to log in is decided per
 * request in certificate_auth.ts (AUTH_CERT_MODE=tls), using `socket.authorized`.
 *
 * Reads process.env directly because this runs before the env module is validated.
 */
export function createNomadHttpServer(handler: Handler) {
  const certPath = process.env.TLS_CERT_PATH
  const keyPath = process.env.TLS_KEY_PATH
  if (!certPath || !keyPath) return createServer(handler)

  const caPath = process.env.TLS_CLIENT_CA_PATH
  return createHttpsServer(
    {
      cert: readFileSync(certPath),
      key: readFileSync(keyPath),
      ...(caPath ? { ca: readFileSync(caPath), requestCert: true, rejectUnauthorized: false } : {}),
    },
    handler
  )
}
