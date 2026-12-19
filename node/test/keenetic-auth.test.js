import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';
import { Keenetic } from '../src/keenetic.js';
import { ndw4AuthUrl } from '../src/keenetic-ndw4.js';

const username = 'router-user';
const password = 'test-password';
const hmac = (key, message) => crypto.createHmac('sha3-512', key).update(message).digest();
const xor = (left, right) => Buffer.from(left.map((byte, i) => byte ^ right[i]));
const legacyHeaders = { 'x-ndm-realm': 'test', 'x-ndm-challenge': 'legacy-challenge' };
const legacyOffer = 'x-ndw2-interactive realm="test"';
const modernOffer = legacyOffer + ', x-ndw4-interactive endpoint="/auth" data="additional-parameters"';

async function router(t, handler) {
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return new Keenetic({ endpoints: `http://127.0.0.1:${server.address().port}`, username, password });
}

for (const mode of ['legacy', 'legacy-account']) {
  test(`Keenetic uses a fresh NDW2 challenge for ${mode}`, async t => {
    const calls = [];
    const keen = await router(t, async (req, res) => {
      if (req.method === 'GET') {
        calls.push('challenge');
        res.writeHead(401, { ...legacyHeaders, 'www-authenticate': mode === 'legacy' ? legacyOffer : modernOffer }).end();
        return;
      }
      const { nonce, password: proof } = JSON.parse(await readBody(req));
      if (nonce) {
        calls.push('NDW4 unavailable');
        res.writeHead(401, { 'www-authenticate': modernOffer }).end();
        return;
      }
      calls.push('NDW2 login');
      const digest = crypto.createHash('md5').update(`${username}:test:${password}`).digest('hex');
      const expected = crypto.createHash('sha256').update('legacy-challenge' + digest).digest('hex');
      res.writeHead(proof === expected ? 200 : 401).end();
    });
    await keen.connect();
    assert.deepEqual(calls, mode === 'legacy'
      ? ['challenge', 'NDW2 login']
      : ['challenge', 'NDW4 unavailable', 'challenge', 'NDW2 login']);
  });
}

for (const validSignature of [true, false]) {
  test(`NDW4 ${validSignature ? 'opens a session with a verified server signature' : 'rejects a bad signature without falling back'}`,
    { skip: typeof crypto.argon2Sync !== 'function' }, async t => {
      const saltBytes = Buffer.alloc(16, 7);
      const salt = saltBytes.toString('base64');
      const key = crypto.argon2Sync('argon2id', {
        message: password, nonce: saltBytes, parallelism: 1, tagLength: 64, memory: 8, passes: 2,
      });
      const clientKey = hmac(key, 'NDW4 Interactive Client Key');
      const serverKey = hmac(key, 'NDW4 Interactive Server Key');
      const stored = crypto.createHash('sha3-512').update(clientKey).digest();
      const calls = [];
      let transcript, signature;
      const keen = await router(t, async (req, res) => {
        if (req.url === '/rci/show/interface') {
          res.writeHead(req.headers.cookie === 'ndm-session=accepted' ? 200 : 401).end('{}');
          return;
        }
        if (req.method === 'GET') {
          calls.push('challenge');
          res.writeHead(401, { ...legacyHeaders, 'www-authenticate': modernOffer }).end();
          return;
        }
        const body = JSON.parse(await readBody(req));
        if (body['signature-proof']) {
          calls.push('final proof');
          const expected = xor(clientKey, hmac(stored, transcript + ';signature4=' + signature));
          if (body['signature-proof'] === expected.toString('base64')) {
            res.writeHead(200, { 'set-cookie': 'ndm-session=accepted; Path=/' }).end();
          } else res.writeHead(401).end();
          return;
        }
        let data;
        if (body.proof) {
          calls.push('client proof');
          const expected = xor(clientKey, hmac(stored, transcript)).toString('base64');
          if (body.proof !== expected) return res.writeHead(403).end();
          signature = (validSignature ? hmac(serverKey, transcript) : Buffer.alloc(64)).toString('base64');
          data = { signature };
        } else {
          calls.push('client nonce');
          const nonce = body.nonce + ':server-nonce';
          transcript = `login1=${username},nonce1=${body.nonce};iter2=2,memcost2=8,nonce2=${nonce},salt2=${salt};login3=${username},nonce3=${nonce}`;
          data = { salt, nonce, iter: 2, memcost: 8 };
        }
        res.writeHead(401, { 'x-ndm-data': Buffer.from(JSON.stringify(data)).toString('base64') }).end();
      });
      if (validSignature) {
        await keen.connect();
        assert.deepEqual(await keen.interfaceStates(), {});
      } else {
        await assert.rejects(keen.connect(), /подпись роутера/);
      }
      assert.deepEqual(calls, validSignature
        ? ['challenge', 'client nonce', 'client proof', 'final proof']
        : ['challenge', 'client nonce', 'client proof']);
    });
}

test('NDW4 authentication endpoints stay on the configured router origin', () => {
  const url = 'https://router.example/auth';
  assert.equal(ndw4AuthUrl(url, 'x-ndw4-interactive endpoint="/api/auth" data="extra"'), 'https://router.example/api/auth');
  for (const endpoint of ['https://other.example/auth', '//other.example/auth', '/\\other.example/auth']) {
    assert.throws(() => ndw4AuthUrl(url, `x-ndw4-interactive endpoint="${endpoint}"`), /недопустимый адрес/);
  }
});

test('a forbidden router does not trigger authentication retries', async t => {
  let requests = 0;
  const keen = await router(t, (req, res) => {
    requests++;
    res.writeHead(403).end();
  });
  await assert.rejects(keen.connect(), { code: 'ROUTER_FORBIDDEN' });
  assert.equal(requests, 1);
});

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}
