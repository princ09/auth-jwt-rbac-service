import http from 'node:http';
import { AuthService } from '../docs/auth.js';
const secret = process.env.JWT_SECRET || crypto.randomUUID() + crypto.randomUUID();
export const auth = new AuthService({ secret, iter: +(process.env.PBKDF2_ITER || 210000) });
const posts = [{ id: 1, title: 'Hello' }];
const send = (res, c, o) => { res.writeHead(c, { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' }); res.end(JSON.stringify(o)); };
const body = (req) => new Promise(ok => { let d = ''; req.on('data', c => d += c); req.on('end', () => { try { ok(JSON.parse(d || '{}')); } catch { ok({}); } }); });
export const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') return send(res, 204, {});
  const p = new URL(req.url, 'http://x').pathname; const b = req.method === 'POST' ? await body(req) : {};
  try {
    if (p === '/health') return send(res, 200, { ok: true });
    if (p === '/auth/register' && req.method === 'POST') return send(res, 201, await auth.register(b.email, b.password));   // public signups are always 'viewer'
    if (p === '/auth/login' && req.method === 'POST') return send(res, 200, await auth.login(b.email, b.password));
    if (p === '/auth/refresh' && req.method === 'POST') return send(res, 200, await auth.refreshTokens(b.refresh_token));
    if (p === '/auth/logout' && req.method === 'POST') { await auth.logout(b.refresh_token); return send(res, 204, {}); }
    if (p === '/posts' && req.method === 'GET') { await auth.authenticate(req.headers.authorization, 'post:read'); return send(res, 200, posts); }
    if (p === '/posts' && req.method === 'POST') { const c = await auth.authenticate(req.headers.authorization, 'post:write'); const post = { id: posts.length + 1, title: String(b.title || '').slice(0, 200), by: c.sub }; posts.push(post); return send(res, 201, post); }
    send(res, 404, { error: 'not found' });
  } catch (e) { send(res, e.status || 500, { error: e.message }); }
});
if (process.argv[1].endsWith('server.js')) server.listen(process.env.PORT || 3000, () => console.log('auth api on :' + (process.env.PORT || 3000)));
