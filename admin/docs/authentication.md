# Authentication

Every page and API of the NOMAD management interface requires an admin login. Only `/login`, `/setup` and `/api/health` are public.

## First run

On the first visit, NOMAD asks you to create the admin account (username + a password of at least 12 characters). Do this right after installing: until an account exists, anyone who reaches port 8080 can create it.

## Managing accounts

Accounts are managed from the host with the `auth:user` command:

```bash
# Reset a forgotten password (or create a new admin)
docker exec -it nomad_admin node ace auth:user admin --password

# Allow a client certificate (by its Common Name) to log in as a user
docker exec -it nomad_admin node ace auth:user alice --cert-cn "alice.nomad"

# List or delete accounts
docker exec -it nomad_admin node ace auth:user --list
docker exec -it nomad_admin node ace auth:user alice --delete
```

All accounts have full admin rights.

## Security settings

| Variable | Default | Effect |
| --- | --- | --- |
| `SESSION_MAX_AGE` | `7d` | How long a password login stays valid without activity |
| `SESSION_SECURE_COOKIE` | `false` | Set to `true` when NOMAD is only reached over HTTPS |
| `AUTH_PASSWORD_LOGIN` | `true` | Set to `false` to allow certificate logins only |

State-changing requests are also protected against cross-site request forgery (CSRF). Scripts that call the API must log in first, keep the `nomad-session` cookie, and send the `XSRF-TOKEN` cookie back in an `X-XSRF-TOKEN` header. A client certificate avoids the login step.

Ten failed logins from the same IP within 15 minutes block that IP for the rest of the window.

## Client-certificate (mTLS) login

A certificate maps to an account through its Common Name (CN), set with `--cert-cn`. Certificate logins are checked on every request and create no session, so revoking or removing a certificate cuts access immediately. Choose one of two modes with `AUTH_CERT_MODE`.

### Behind a reverse proxy (`AUTH_CERT_MODE=proxy`)

The proxy terminates TLS, verifies the client certificate against your CA and forwards the result:

| Variable | Default |
| --- | --- |
| `AUTH_CERT_TRUSTED_PROXIES` | *(required)* comma-separated IPs or CIDRs of the proxy as NOMAD sees it, e.g. `172.18.0.10` |
| `AUTH_CERT_HEADER_VERIFY` | `X-SSL-Client-Verify` (must equal `SUCCESS`) |
| `AUTH_CERT_HEADER_SUBJECT` | `X-SSL-Client-S-DN` (subject DN, the CN is extracted) |

The headers are ignored unless the TCP connection comes from a trusted proxy. The proxy must **overwrite** these headers on every request. nginx example:

```nginx
ssl_client_certificate /etc/nginx/nomad-clients-ca.pem;
ssl_verify_client optional;   # "on" to forbid password logins at the proxy

location / {
  proxy_pass http://NOMAD_HOST:8080;
  proxy_set_header X-SSL-Client-Verify $ssl_client_verify;
  proxy_set_header X-SSL-Client-S-DN   $ssl_client_s_dn;
}
```

### NOMAD serves TLS itself (`AUTH_CERT_MODE=tls`)

| Variable | Effect |
| --- | --- |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | Server certificate and key: NOMAD listens with HTTPS instead of HTTP |
| `TLS_CLIENT_CA_PATH` | CA bundle used to verify client certificates |

Browsers are asked for a certificate but may decline it, so password login keeps working unless `AUTH_CERT_MODE=tls` is combined with `AUTH_PASSWORD_LOGIN=false`. Mount the files into the `admin` container. If you switch to HTTPS, also set `SESSION_SECURE_COOKIE=true` and update the container healthcheck URL.

Check which identity a request is authenticated as with `GET /api/auth/me`.

## Service Logs (Dozzle)

The logs UI on port 9999 has its own login, generated during installation and shown once at the end of the install script. To set or reset it:

```bash
docker run --rm amir20/dozzle:v10.0 generate --name Admin --password '<password>' admin \
  | sudo tee /opt/project-nomad/dozzle/users.yml
docker restart nomad_dozzle
```
