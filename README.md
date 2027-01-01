# SecureAuth

[![CI](https://github.com/josdotcom/secureauth/actions/workflows/ci.yml/badge.svg)](https://github.com/josdotcom/secureauth/actions/workflows/ci.yml)

A multi-tenant OAuth 2.1 / OpenID Connect authorization server, built on Spring Boot 4 and Spring Authorization Server, with PostgreSQL behind it.

Applications send their users here to log in. SecureAuth checks the password, asks for a second factor if the user has one, and hands the application a signed access token and a refresh token.

I built it to understand what an identity provider such as Keycloak does under the hood, by writing the parts that are easy to get wrong: refresh-token rotation, reuse detection, MFA, and tenant isolation.

## What it does

| Area | What is implemented |
|---|---|
| OAuth 2.1 / OIDC | Authorization code flow with PKCE, refresh tokens, OIDC discovery and JWKS endpoints |
| Clients | Confidential clients (secret, stored as a BCrypt hash) and public clients (browser apps: no secret, PKCE required) |
| Multi-tenancy | Every user, role and client belongs to a tenant. The same email can exist in two tenants. At login the tenant is taken from the client that started the request, never from user input |
| Access tokens | JWT signed with RS256, valid for 15 minutes, carrying `tenant`, `uid`, `roles` and `authorities` claims |
| Refresh tokens | Rotated on every use. Only a SHA-256 hash is stored. Reusing an old token revokes the whole token family |
| MFA | TOTP (Google Authenticator and similar). Secrets are encrypted with AES-256-GCM. 10 one-time recovery codes, stored hashed |
| Authorization | Roles and permissions per tenant, enforced with `@PreAuthorize` from the JWT claims |
| Rate limiting | 5 requests per minute on `POST /login` (per IP and username) and `POST /oauth2/token` (per IP). Over the limit returns `429` with `Retry-After` |
| Audit log | Login success and failure, MFA enabled, and refresh-token reuse, each with tenant, user and client IP |
| Response headers | Content-Security-Policy and HSTS |
| Database | Schema owned by Flyway migrations. Hibernate only validates it at startup |

## How a login works

1. The client application sends the browser to `/oauth2/authorize` with its `client_id` and a PKCE challenge.
2. SecureAuth shows the login form. The tenant is looked up from that `client_id`, so a user of tenant A can never log in through a client of tenant B.
3. If the user has MFA enabled, the session is held in a "pending" state and the user is sent to `/mfa`. They are logged in only after a valid TOTP code or an unused recovery code.
4. The browser is redirected back to the client with an authorization code.
5. The client exchanges the code, plus the PKCE verifier, at `/oauth2/token` for an access token and a refresh token.

## Refresh-token reuse detection

A refresh token in a browser can be stolen. The defence here follows RFC 6819 §5.2.2.3 and the OAuth 2.0 for Browser-Based Apps guidance:

- Every refresh returns a **new** refresh token and marks the old one `ROTATED`.
- All tokens that descend from one login share a **family id**.
- If a rotated or revoked token is presented again, either the attacker or the real user is holding a stale copy. SecureAuth cannot tell which, so it revokes the **whole family**, removes the authorization, and writes a `TOKEN_REUSE_DETECTED` audit row. Both parties have to log in again.

This is done by wrapping Spring Authorization Server's `OAuth2AuthorizationService` in [`TrackingOAuth2AuthorizationService`](src/main/java/secureAuth/pro/security/TrackingOAuth2AuthorizationService.java), so the framework's own storage stays untouched.

Spring Authorization Server does not issue refresh tokens to public clients by default. Because rotation and reuse detection are in place, [`PublicClientRefreshTokenGenerator`](src/main/java/secureAuth/pro/security/PublicClientRefreshTokenGenerator.java) and its converter and provider add that, so a single-page app can stay logged in without a client secret.

## Tech stack

- Java 21, Spring Boot 4.1, Spring Security, Spring Authorization Server
- PostgreSQL 16, Spring Data JPA, Flyway
- Bucket4j (rate limiting), `dev.samstevens.totp` (TOTP), Nimbus JOSE + JWT
- JUnit 5, Mockito, AssertJ, Testcontainers
- Docker (multi-stage build, non-root user), GitHub Actions

## Run it locally

You need Java 21 and Docker.

**1. Start PostgreSQL**

```bash
docker compose up -d postgres
```

It listens on port `5433` on your machine.

**2. Start the application with the `dev` profile**

```bash
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev
```

On Windows use `mvnw.cmd`. The server starts on `http://127.0.0.1:8085`. Flyway creates the tables on the first start.

The `dev` profile seeds this data:

| What | Value |
|---|---|
| Tenant id | `22222222-2222-2222-2222-222222222222` |
| User | `dev@secureauth.pro` / `dev-passwword`, with role `ADMIN` and permissions `user:read`, `user:write` |
| Confidential client | id `11111111-1111-1111-1111-111111111111`, secret `dev-secret`, redirect `http://127.0.0.1:8085/login/oauth2/code/dev` |
| Public client (SPA) | id `33333333-3333-3333-3333-333333333333`, no secret, redirect `http://127.0.0.1:5173/callback` |

These values exist only under the `dev` profile. Do not use it anywhere public.

### Running everything in Docker

```bash
export SECUREAUTH_MFA_ENCRYPTION_KEY=$(openssl rand -base64 32)
docker compose up --build
```

This builds the image and starts the application and PostgreSQL together. No demo data is seeded in this mode, so you have to insert a tenant's client into `client_apps` yourself before you can log in.

## Try the authorization code flow

With the `dev` profile running:

**1. Create a PKCE verifier and challenge**

```bash
VERIFIER=$(openssl rand -base64 64 | tr -d '=+/\n' | cut -c1-64)
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=')
echo "$CHALLENGE"
```

**2. Open this URL in a browser**, with your challenge in place of `CHALLENGE`:

```
http://127.0.0.1:8085/oauth2/authorize?response_type=code&client_id=11111111-1111-1111-1111-111111111111&redirect_uri=http://127.0.0.1:8085/login/oauth2/code/dev&scope=openid%20profile&code_challenge=CHALLENGE&code_challenge_method=S256
```

Log in as the dev user. The browser is redirected to the redirect URI with `?code=...` in the address bar. Nothing is served at that address, so the page itself shows an error; copy the code from the URL.

**3. Exchange the code for tokens**

```bash
curl -s -u 11111111-1111-1111-1111-111111111111:dev-secret \
  http://127.0.0.1:8085/oauth2/token \
  -d grant_type=authorization_code \
  -d code=PASTE_THE_CODE \
  -d redirect_uri=http://127.0.0.1:8085/login/oauth2/code/dev \
  -d code_verifier="$VERIFIER"
```

The response has an `access_token`, a `refresh_token` and an `id_token`.

**4. Call a protected endpoint**

```bash
curl -s http://127.0.0.1:8085/api/admin/users -H "Authorization: Bearer ACCESS_TOKEN"
```

**5. See reuse detection work**

Use the refresh token once to get a new pair:

```bash
curl -s -u 11111111-1111-1111-1111-111111111111:dev-secret \
  http://127.0.0.1:8085/oauth2/token \
  -d grant_type=refresh_token \
  -d refresh_token=REFRESH_TOKEN
```

Now send the **same old** refresh token again. The request is rejected, the new token from the first call stops working too, and the `audit_logs` table has a `TOKEN_REUSE_DETECTED` row.

## Endpoints

| Method and path | Purpose | Access |
|---|---|---|
| `GET /oauth2/authorize` | Start the authorization code flow | Browser, after login |
| `POST /oauth2/token` | Exchange a code or a refresh token | Client authentication |
| `GET /oauth2/jwks` | Public signing keys | Open |
| `GET /.well-known/openid-configuration` | OIDC discovery document | Open |
| `POST /api/register` | Create a user in the tenant given by the `X-Tenant-Id` header | Open |
| `POST /api/login` | Check a user's email and password | Open |
| `POST /api/mfa/enroll` | Start TOTP enrollment, returns the secret and an `otpauth://` URI | Bearer token |
| `POST /api/mfa/confirm` | Confirm enrollment with a code, returns 10 recovery codes | Bearer token |
| `GET` and `POST /mfa` | The second-factor page during login | Pending login session |
| `GET /api/admin/users` | Example of a permission-protected endpoint | `user:read` |
| `DELETE /api/admin/users/{id}` | Example of a permission-protected endpoint | `user:delete` |

## Tests

```bash
./mvnw verify
```

- 23 unit tests cover the public-client refresh-token converter, provider and generator, and the mapping from the `client_apps` table to Spring's `RegisteredClient`.
- One integration test starts the full application against a real PostgreSQL in Testcontainers, which also proves that the Flyway migrations match the JPA entities. It needs Docker.

GitHub Actions runs the same command on every push and pull request to `main`, then builds the Docker image.

## Project layout

```
src/main/java/secureAuth/pro/
  config/       security filter chains, token customisation, dev seed data
  controller/   REST endpoints and the MFA page
  domain/       JPA entities: User, Role, Permission, ClientApp, RefreshToken, MfaSecret, AuditLog
  security/     tenant-aware login, token tracking, public-client refresh, rate limiting, encryption
  service/      user, MFA and audit services
src/main/resources/db/migration/   Flyway SQL migrations
```

## Known limitations

These are the gaps I know about, and what I would do about each.

- **The signing key is generated at startup and kept in memory.** A restart makes every issued access token invalid, and two instances would not accept each other's tokens. Next step: load the key from a keystore or a secrets manager, with key rotation.
- **Rate-limit buckets live in the memory of one instance**, and old buckets are never removed. Next step: keep the counters in Redis.
- **`X-Forwarded-For` is trusted as sent.** Behind a known proxy that is fine; exposed directly, a caller can fake their IP. Next step: trust the header only from configured proxy addresses.
- **CSRF protection is disabled** on the application filter chain, which includes the login and MFA forms.
- **There is no API or screen for registering clients.** Clients are rows in `client_apps`, seeded only under the `dev` profile.
- **The admin endpoints return placeholder data.** They exist to show the permission checks.
- **A development MFA encryption key is committed** in the properties files. Any real deployment must set `SECUREAUTH_MFA_ENCRYPTION_KEY` to its own 32-byte, base64-encoded key.
