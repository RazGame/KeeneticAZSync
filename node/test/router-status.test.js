import assert from 'node:assert/strict';
import test from 'node:test';
import { createRouterStatusReader } from '../src/router-status.js';

const router = { endpoints: ['https://router.example'], username: 'router-user', password: 'test-password' };

test('status shares parallel reads, reuses sessions and renews an expired session once', async () => {
  let now = 0;
  let logins = 0, reads = 0, activeSession = 1;
  const readStatus = createRouterStatusReader({
    now: () => now,
    connect: () => {
      let session;
      return {
        endpoints: router.endpoints,
        connect: async () => { session = ++logins; },
        interfaceStates: async () => {
          reads++;
          if (session !== activeSession) throw new Error('Rejected', { cause: { status: 401 } });
          return { VPN: { connected: true } };
        },
      };
    },
  });
  const first = readStatus('Router', router);
  assert.equal(readStatus('Router', router), first);
  assert.equal((await first).ok, true);
  assert.equal((await readStatus('Router', router)).ok, true);
  assert.deepEqual({ logins, reads }, { logins: 1, reads: 1 });
  now += 2000;
  assert.equal((await readStatus('Router', router)).ok, true);
  assert.deepEqual({ logins, reads }, { logins: 1, reads: 2 });
  activeSession = 2;
  now += 2000;
  assert.equal((await readStatus('Router', router)).ok, true);
  assert.deepEqual({ logins, reads }, { logins: 2, reads: 4 });
});

test('status returns the HTTP denial and delays further attempts until cooldown or access changes', async () => {
  let now = 0, attempts = 0;
  const readStatus = createRouterStatusReader({
    now: () => now,
    connect: () => ({
      endpoints: router.endpoints,
      connect: async () => {
        attempts++;
        throw Object.assign(new Error('Forbidden'), { code: 'ROUTER_FORBIDDEN' });
      },
    }),
  });
  const first = await readStatus('Router', router);
  assert.equal(first.code, 'ROUTER_FORBIDDEN');
  assert.deepEqual(await readStatus('Router', router), first);
  assert.equal(attempts, 1);
  now += 121000;
  await readStatus('Router', router);
  assert.equal(attempts, 2);
  await readStatus('Router', { ...router, password: 'new-test-password' });
  assert.equal(attempts, 3);
});
