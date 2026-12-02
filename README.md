# Auth System: JWT, Refresh Rotation, RBAC, OAuth2 PKCE

An authentication core on the WebCrypto API (same code runs in Node and in the browser demo), plus a small HTTP API.

**Live demo (runs in your browser):** https://princ09.github.io/auth-jwt-rbac-service/

## Features (all tested)
- Passwords: PBKDF2-SHA256 with per-user salt; constant-time compare; same work for unknown users to avoid timing-based user enumeration.
- Access tokens: HS256 JWT, 15 minutes. Verification pins the algorithm (rejects `alg=none`), checks signature and expiry.
- Refresh tokens: random, stored hashed, **single use with rotation**. Replaying a used token is treated as theft and revokes the whole session family.
- RBAC: roles map to permissions (`viewer`, `editor`, `admin`); 401 for no/invalid token, 403 for missing permission.
- Brute force: lockout after 5 failures for 15 minutes.
- OAuth2 authorization code with PKCE (S256): single-use codes, exact redirect URI match.

## Run
```bash
npm test
JWT_SECRET=change-me npm start   # POST /auth/register|login|refresh|logout, GET/POST /posts
```

## Honest limits
In-memory stores (no database). HS256 with a shared secret; production services that need third-party verification should use RS256/EdDSA with a JWKS endpoint. No email verification, MFA or password reset. Tokens in a browser should live in HttpOnly cookies rather than JS-accessible storage. Treat this as a reference implementation, not a drop-in identity provider.
