import { createHmac, randomBytes } from 'node:crypto';
import { Keenetic } from './keenetic.js';
import { safeMessage } from './security.js';

export function createRouterStatusReader({ now = Date.now, connect = options => new Keenetic(options) } = {}) {
  const entries = new Map();
  const key = randomBytes(32);

  async function read(entry, options) {
    const signal = AbortSignal.timeout(15000);
    const open = async () => {
      const keen = connect(options);
      const endpointTimeout = keen.endpoints.length > 1 ? Math.max(1, Math.floor(12500 / keen.endpoints.length)) : undefined;
      await keen.connect({ signal, endpointTimeout });
      entry.client = keen;
      return keen;
    };
    try {
      const cached = entry.client;
      const keen = cached || await open();
      let interfaces;
      try {
        interfaces = await keen.interfaceStates({ signal });
      } catch (error) {
        if (!cached || error.cause?.status !== 401) throw error;
        interfaces = await (await open()).interfaceStates({ signal });
      }
      const result = { ok: true, interfaces };
      entry.latest = { until: now() + 1500, result };
      return result;
    } catch (error) {
      entry.client = null;
      entry.latest = null;
      const forbidden = error.code === 'ROUTER_FORBIDDEN' || error.cause?.status === 403;
      const result = {
        ok: false,
        error: forbidden ? 'Веб-доступ к роутеру отклонён (HTTP 403)' :
          signal.aborted ? 'Роутер не ответил за 15 секунд' : safeMessage(error.message),
        interfaces: {},
      };
      if (forbidden) {
        result.code = 'ROUTER_FORBIDDEN';
        entry.denied = { until: now() + 120000, result };
      }
      return result;
    }
  }

  return (name, router) => {
    const options = {
      endpoints: router.endpoints || router.endpoint,
      username: router.username,
      password: router.password,
      insecure: router.insecure === true,
    };
    const at = now();
    for (const [id, entry] of entries) {
      if (!entry.pending && at - entry.touched > 300000) entries.delete(id);
    }
    const signature = createHmac('sha256', key).update(JSON.stringify(options)).digest('hex');
    let entry = entries.get(name);
    if (entry?.signature !== signature) {
      entry = { signature, touched: at, client: null, pending: null, denied: null, latest: null };
      entries.set(name, entry);
    }
    entry.touched = at;
    if (entry.pending) return entry.pending;
    if (entry.denied?.until > at) return Promise.resolve(entry.denied.result);
    if (entry.latest?.until > at) return Promise.resolve(entry.latest.result);
    entry.denied = null;
    entry.pending = read(entry, options).finally(() => { entry.pending = null; });
    return entry.pending;
  };
}
