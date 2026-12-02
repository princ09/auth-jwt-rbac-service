import test from 'node:test';
import assert from 'node:assert/strict';
import { AuthService, signJwt, verifyJwt, can, sha256, hashPassword, verifyPassword } from '../docs/auth.js';
const mk = async () => { let t = 1_700_000_000_000; const clock = () => t; clock.adv = (ms) => (t += ms); const a = new AuthService({ secret: 's3cret-for-tests', now: clock, iter: 1000 }); await a.register('Ann@x.com', 'correct horse battery', ['editor']); await a.register('root@x.com', 'another long password', ['admin']); return { a, clock }; };
await test('password hashing: salted, verifies, rejects wrong', async () => { const h1 = await hashPassword('pw-pw-pw-pw', undefined, 1000), h2 = await hashPassword('pw-pw-pw-pw', undefined, 1000); assert.notEqual(h1, h2); assert.ok(await verifyPassword('pw-pw-pw-pw', h1)); assert.ok(!(await verifyPassword('nope', h1))); });
await test('jwt: roundtrip, tamper, expiry, alg=none', async () => {
  const t = await signJwt({ sub: 'a' }, 'k'); assert.equal((await verifyJwt(t, 'k')).sub, 'a');
  await assert.rejects(verifyJwt(t, 'other'), /signature/); const [h, b, s] = t.split('.');
  const forged = Buffer.from(JSON.stringify({ sub: 'admin', exp: 9e9 })).toString('base64url'); await assert.rejects(verifyJwt(`${h}.${forged}.${s}`, 'k'), /signature/);
  const none = Buffer.from('{"alg":"none"}').toString('base64url'); await assert.rejects(verifyJwt(`${none}.${b}.`, 'k'), /alg/);
  const old = await signJwt({ sub: 'a' }, 'k', { expSec: 10, now: () => 1000 }); await assert.rejects(verifyJwt(old, 'k'), /expired/);
});
await test('login, protected call, RBAC 403', async () => {
  const { a } = await mk(); const tok = await a.login('ann@x.com', 'correct horse battery');
  assert.equal((await a.authenticate('Bearer ' + tok.access_token, 'post:write')).sub, 'ann@x.com');
  await assert.rejects(a.authenticate('Bearer ' + tok.access_token, 'post:delete'), (e) => e.status === 403); await assert.rejects(a.authenticate(undefined), /missing/);
  assert.ok(can(['admin'], 'user:manage') && !can(['viewer'], 'post:write'));
});
await test('refresh rotation and reuse detection revokes the family', async () => {
  const { a } = await mk(); const t1 = await a.login('ann@x.com', 'correct horse battery'); const t2 = await a.refreshTokens(t1.refresh_token); assert.notEqual(t1.refresh_token, t2.refresh_token);
  await assert.rejects(a.refreshTokens(t1.refresh_token), /reuse/);            // attacker replays the old token
  await assert.rejects(a.refreshTokens(t2.refresh_token), /revoked/);          // the legit new token is dead too
});
await test('access token expires; logout revokes refresh', async () => {
  const { a, clock } = await mk(); const t = await a.login('ann@x.com', 'correct horse battery'); clock.adv(16 * 60000); await assert.rejects(a.authenticate('Bearer ' + t.access_token), /expired/);
  await a.logout(t.refresh_token); await assert.rejects(a.refreshTokens(t.refresh_token), /revoked/);
});
await test('lockout after repeated failures, generic error for unknown user', async () => {
  const { a, clock } = await mk(); for (let i = 0; i < 5; i++) await assert.rejects(a.login('ann@x.com', 'bad'), /invalid credentials/);
  await assert.rejects(a.login('ann@x.com', 'correct horse battery'), (e) => e.status === 429); clock.adv(16 * 60000); assert.ok((await a.login('ann@x.com', 'correct horse battery')).access_token);
  await assert.rejects(a.login('ghost@x.com', 'whatever'), /invalid credentials/);
});
await test('registration validation', async () => { const { a } = await mk(); await assert.rejects(a.register('bad', 'long enough pw'), /email/); await assert.rejects(a.register('n@x.com', 'short'), /10/); await assert.rejects(a.register('ann@x.com', 'long enough pw'), (e) => e.status === 409); });
await test('OAuth2 code + PKCE', async () => {
  const { a } = await mk(); a.registerClient('spa', ['https://app/cb']); const verifier = 'v'.repeat(43), challenge = await sha256(verifier);
  const code = await a.authorize({ clientId: 'spa', redirectUri: 'https://app/cb', codeChallenge: challenge, email: 'ann@x.com', password: 'correct horse battery' });
  await assert.rejects(a.token({ code, clientId: 'spa', redirectUri: 'https://app/cb', codeVerifier: 'wrong' }), /PKCE/);
  await assert.rejects(a.token({ code, clientId: 'spa', redirectUri: 'https://app/cb', codeVerifier: verifier }), /invalid_grant/);   // code is single use, burned by the failed attempt
  const code2 = await a.authorize({ clientId: 'spa', redirectUri: 'https://app/cb', codeChallenge: challenge, email: 'ann@x.com', password: 'correct horse battery' });
  assert.ok((await a.token({ code: code2, clientId: 'spa', redirectUri: 'https://app/cb', codeVerifier: verifier })).access_token);
  await assert.rejects(a.authorize({ clientId: 'spa', redirectUri: 'https://evil/cb', codeChallenge: challenge, email: 'ann@x.com', password: 'x' }), /redirect_uri/);
});
