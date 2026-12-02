// Auth core on WebCrypto (works in browsers and Node 20+): PBKDF2 passwords, HS256 JWT access tokens,
// rotating refresh tokens with reuse detection, RBAC, login lockout, OAuth2 authorization-code + PKCE.
const enc = new TextEncoder(), dec = new TextDecoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64uDec = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const rand = (n = 32) => b64u(crypto.getRandomValues(new Uint8Array(n)));
export const sha256 = async (s) => b64u(await crypto.subtle.digest('SHA-256', enc.encode(s)));

export async function hashPassword(pw, salt = rand(16), iter = 100000) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode(salt), iterations: iter, hash: 'SHA-256' }, k, 256);
  return `pbkdf2$${iter}$${salt}$${b64u(bits)}`;
}
export async function verifyPassword(pw, stored) {
  const [, iter, salt, h] = stored.split('$'); const again = (await hashPassword(pw, salt, +iter)).split('$')[3];
  let d = 0; for (let i = 0; i < Math.max(h.length, again.length); i++) d |= (h.charCodeAt(i) || 0) ^ (again.charCodeAt(i) || 0); return d === 0; // constant-time-ish compare
}
async function hmac(secret) { return crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']); }
export async function signJwt(payload, secret, { expSec = 900, now = () => Math.floor(Date.now() / 1000) } = {}) {
  const head = b64u(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))), body = b64u(enc.encode(JSON.stringify({ iat: now(), exp: now() + expSec, ...payload })));
  const sig = b64u(await crypto.subtle.sign('HMAC', await hmac(secret), enc.encode(head + '.' + body))); return `${head}.${body}.${sig}`;
}
export async function verifyJwt(token, secret, { now = () => Math.floor(Date.now() / 1000) } = {}) {
  const p = String(token).split('.'); if (p.length !== 3) throw new AuthError('malformed token');
  const h = JSON.parse(dec.decode(b64uDec(p[0]))); if (h.alg !== 'HS256') throw new AuthError('unsupported alg');   // never trust alg from the token (alg=none attack)
  if (!(await crypto.subtle.verify('HMAC', await hmac(secret), b64uDec(p[2]), enc.encode(p[0] + '.' + p[1])))) throw new AuthError('bad signature');
  const c = JSON.parse(dec.decode(b64uDec(p[1]))); if (c.exp < now()) throw new AuthError('token expired'); return c;
}
export class AuthError extends Error { constructor(m, status = 401) { super(m); this.status = status; } }

export const ROLES = { viewer: ['post:read'], editor: ['post:read', 'post:write'], admin: ['post:read', 'post:write', 'post:delete', 'user:manage'] };
export const can = (roles, perm) => roles.some(r => (ROLES[r] || []).includes(perm));

export class AuthService {
  constructor({ secret, now = () => Date.now(), accessSec = 900, refreshSec = 7 * 86400, iter = 100000, maxFails = 5, lockMs = 15 * 60000 } = {}) {
    Object.assign(this, { secret, now, accessSec, refreshSec, iter, maxFails, lockMs }); this.users = new Map(); this.refresh = new Map(); this.families = new Map(); this.codes = new Map(); this.clients = new Map();
  }
  async register(email, password, roles = ['viewer']) {
    email = String(email).toLowerCase(); if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new AuthError('invalid email', 400);
    if (password.length < 10) throw new AuthError('password must be at least 10 characters', 400); if (this.users.has(email)) throw new AuthError('email already registered', 409);
    this.users.set(email, { email, hash: await hashPassword(password, undefined, this.iter), roles, fails: 0, lockedUntil: 0 }); return { email, roles };
  }
  async login(email, password) {
    email = String(email).toLowerCase(); const u = this.users.get(email);
    if (u && u.lockedUntil > this.now()) throw new AuthError('account temporarily locked', 429);
    const ok = u ? await verifyPassword(password, u.hash) : (await hashPassword(password, 'x', this.iter), false);   // same work for unknown users: no user enumeration by timing
    if (!ok) { if (u && ++u.fails >= this.maxFails) { u.lockedUntil = this.now() + this.lockMs; u.fails = 0; } throw new AuthError('invalid credentials'); }
    u.fails = 0; return this._issue(u, 'fam_' + rand(8));
  }
  async _issue(u, family) {
    const access = await signJwt({ sub: u.email, roles: u.roles }, this.secret, { expSec: this.accessSec, now: () => Math.floor(this.now() / 1000) });
    const rt = rand(32), h = await sha256(rt); this.refresh.set(h, { email: u.email, family, used: false, exp: this.now() + this.refreshSec * 1000 });
    this.families.set(family, { revoked: false }); return { access_token: access, refresh_token: rt, token_type: 'Bearer', expires_in: this.accessSec };
  }
  // Rotation: each refresh token is single use. Presenting a used one means theft: revoke the whole family.
  async refreshTokens(rt) {
    const h = await sha256(rt), r = this.refresh.get(h); if (!r) throw new AuthError('invalid refresh token');
    const fam = this.families.get(r.family); if (fam.revoked) throw new AuthError('session revoked');
    if (r.used) { fam.revoked = true; throw new AuthError('refresh token reuse detected: session revoked'); }
    if (r.exp < this.now()) throw new AuthError('refresh token expired'); r.used = true; return this._issue(this.users.get(r.email), r.family);
  }
  async logout(rt) { const r = this.refresh.get(await sha256(rt)); if (r) this.families.get(r.family).revoked = true; }
  async authenticate(header, perm) {
    if (!header?.startsWith('Bearer ')) throw new AuthError('missing bearer token');
    const c = await verifyJwt(header.slice(7), this.secret, { now: () => Math.floor(this.now() / 1000) });
    if (perm && !can(c.roles, perm)) throw new AuthError('forbidden: requires ' + perm, 403); return c;
  }
  // OAuth2 authorization code with PKCE (S256) for public clients.
  registerClient(id, redirectUris) { this.clients.set(id, { redirectUris }); }
  async authorize({ clientId, redirectUri, codeChallenge, email, password }) {
    const c = this.clients.get(clientId); if (!c || !c.redirectUris.includes(redirectUri)) throw new AuthError('invalid client or redirect_uri', 400);
    if (!codeChallenge) throw new AuthError('PKCE code_challenge required', 400); const u = this.users.get(String(email).toLowerCase());
    if (!u || !(await verifyPassword(password, u.hash))) throw new AuthError('invalid credentials'); const code = rand(24);
    this.codes.set(code, { email: u.email, clientId, redirectUri, codeChallenge, exp: this.now() + 60000 }); return code;
  }
  async token({ code, clientId, redirectUri, codeVerifier }) {
    const c = this.codes.get(code); this.codes.delete(code); // single use
    if (!c || c.exp < this.now() || c.clientId !== clientId || c.redirectUri !== redirectUri) throw new AuthError('invalid_grant', 400);
    if ((await sha256(codeVerifier || '')) !== c.codeChallenge) throw new AuthError('PKCE verification failed', 400); return this._issue(this.users.get(c.email), 'fam_' + rand(8));
  }
}
