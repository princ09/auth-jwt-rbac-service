import test from 'node:test';
import assert from 'node:assert/strict';
import { server, auth } from '../server/server.js';
test('HTTP flow: register, login, RBAC, refresh', async (t) => {
  await new Promise(r => server.listen(0, r)); t.after(() => server.close()); const base = 'http://localhost:' + server.address().port;
  const call = async (m, p, b, tok) => { const r = await fetch(base + p, { method: m, headers: { 'content-type': 'application/json', ...(tok ? { authorization: 'Bearer ' + tok } : {}) }, body: b ? JSON.stringify(b) : undefined }); return [r.status, r.status === 204 ? {} : await r.json()]; };
  assert.equal((await call('POST', '/auth/register', { email: 'v@x.com', password: 'a-long-password' }))[0], 201);
  const [, tk] = await call('POST', '/auth/login', { email: 'v@x.com', password: 'a-long-password' });
  assert.equal((await call('GET', '/posts', null, tk.access_token))[0], 200);
  assert.equal((await call('POST', '/posts', { title: 'x' }, tk.access_token))[0], 403);   // viewer cannot write
  assert.equal((await call('GET', '/posts'))[0], 401);
  assert.equal((await call('POST', '/auth/refresh', { refresh_token: tk.refresh_token }))[0], 200);
  assert.equal((await call('POST', '/auth/refresh', { refresh_token: tk.refresh_token }))[0], 401);  // reuse
});
