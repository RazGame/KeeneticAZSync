import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { request } from './util/http.js';

const hmac = (key, value) => crypto.createHmac('sha3-512', key).update(value).digest();
const xor = (left, right) => Buffer.from(left.map((byte, index) => byte ^ right[index]));

export function ndw4AuthUrl(authUrl, authenticate) {
  const offer = /(?:^|,\s*)x-ndw4-interactive(?=[\s,]|$)([^,]*)/i.exec(authenticate || '');
  if (!offer) return null;

  const parameters = offer[1];
  if (!/(?:^|\s)endpoint\s*=/i.test(parameters)) return authUrl;
  const endpoint = /(?:^|\s)endpoint\s*=\s*"([^"]+)"(?=\s|$)/i.exec(parameters)?.[1];
  if (!endpoint || !/^\/(?!\/)[a-zA-Z0-9._~/-]+$/.test(endpoint)) {
    throw new Error('Роутер указал недопустимый адрес входа NDW4');
  }
  return new URL(endpoint, authUrl).href;
}

function authData(response, step) {
  if (response.status !== 401) throw new Error(`NDW4: ${step}, HTTP ${response.status}`);
  const value = response.headers['x-ndm-data'];
  if (value) {
    try {
      return JSON.parse(Buffer.from(value, 'base64').toString('utf8')) ?? {};
    } catch {
      // Report the stage without including data from the server in the error.
    }
  }
  throw new Error(`NDW4: роутер не вернул данные для этапа «${step}»`);
}

export async function authenticateNdw4({ url, jar, insecure, signal, username, password }) {
  if (typeof crypto.argon2 !== 'function') throw new Error('Для входа NDW4 нужен Node.js 24.7 или новее');
  const post = data => request({
    url, jar, insecure, signal, method: 'POST', timeout: 8000, maxBytes: 65536,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  const clientNonce = crypto.randomBytes(16).toString('base64');
  const first = await post({ login: username, nonce: clientNonce });
  // Some routers advertise NDW4 before the account has an NDW4 password record.
  // They return only the legacy offer, without a challenge for either method.
  if (first.status === 401 && !first.headers['x-ndm-data'] && !first.headers['x-ndm-challenge'] &&
      /(?:^|,\s*)x-ndw2-interactive(?=[\s,]|$)/i.test(first.headers['www-authenticate'] || '')) return false;
  const { salt, nonce, iter, memcost } = authData(first, 'запрос входа');
  const saltBytes = typeof salt === 'string' ? Buffer.from(salt, 'base64') : Buffer.alloc(0);
  if (saltBytes.length !== 16 || salt !== saltBytes.toString('base64') ||
      typeof nonce !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(nonce) || iter !== 2 || memcost !== 8) {
    throw new Error('NDW4: роутер вернул недопустимые параметры входа');
  }

  const key = await promisify(crypto.argon2)('argon2id', {
    message: password, nonce: saltBytes, parallelism: 1, tagLength: 64, memory: memcost, passes: iter,
  });
  const clientKey = hmac(key, 'NDW4 Interactive Client Key');
  const storedKey = crypto.createHash('sha3-512').update(clientKey).digest();
  const serverKey = hmac(key, 'NDW4 Interactive Server Key');
  const transcript = [
    `login1=${username},nonce1=${clientNonce}`,
    `iter2=${iter},memcost2=${memcost},nonce2=${nonce},salt2=${salt}`,
    `login3=${username},nonce3=${nonce}`,
  ].join(';');

  const proof = xor(clientKey, hmac(storedKey, transcript)).toString('base64');
  const { signature } = authData(await post({ login: username, nonce, proof }), 'проверка учётных данных');
  const expected = hmac(serverKey, transcript).toString('base64');
  if (typeof signature !== 'string' || signature.length !== expected.length ||
      Buffer.byteLength(signature) !== expected.length ||
      !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
    throw new Error('NDW4: подпись роутера не прошла проверку');
  }

  const finalProof = xor(clientKey, hmac(storedKey, transcript + ';signature4=' + signature));
  const result = await post({ login: username, nonce, 'signature-proof': finalProof.toString('base64') });
  if (result.status !== 200 || !jar.cookies.size) throw new Error(`NDW4: роутер не подтвердил вход, HTTP ${result.status}`);
  return true;
}
