import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  EmulatedEnvironment,
  assertSandboxNetworkAllowed,
  runIsolatedSandboxTask,
} from '../src/engine/sandbox_emulator.js';

describe('Sandbox Containment, Egress-Deny & Quota Termination (SC-1.1, SC-2.1, FR-2.4)', () => {
  it('blocks outbound egress attempts from sandbox workers (SC-1.1)', async () => {
    assert.throws(() => assertSandboxNetworkAllowed('1.1.1.1'), /EGRESS_DENIED/);
    assert.deepEqual(assertSandboxNetworkAllowed('127.0.0.1'), { allowed: true, host: '127.0.0.1' });

    await assert.rejects(
      runIsolatedSandboxTask({
        taskType: 'test_egress_attempt',
        payload: { targetHost: '8.8.8.8' },
        maxWallClockMs: 5000,
      }),
      (err) => err.code === 'EGRESS_DENIED'
    );
  });

  it('terminates runaway worker job exceeding wall-clock quota (SC-2.1)', async () => {
    await assert.rejects(
      runIsolatedSandboxTask({
        taskType: 'test_quota_spin',
        payload: { mode: 'cpu' },
        maxWallClockMs: 250,
        maxMemoryMb: 64,
      }),
      (err) => err.code === 'QUOTA_EXCEEDED'
    );
  });

  it('supports deterministic snapshot and restore of emulated NVRAM & services (FR-2.4)', () => {
    const env = new EmulatedEnvironment({
      firmwareId: 'test-fw',
      binaries: [{ path: '/bin/httpd', architecture: 'MIPS', banned_functions: ['strcpy'], stack_canary: false }],
    });
    env.saveSnapshot('boot');
    env.nvram.set('lan_ipaddr', '10.99.99.99');
    assert.equal(env.nvram.get('lan_ipaddr'), '10.99.99.99');

    env.restoreSnapshot('boot');
    assert.equal(env.nvram.get('lan_ipaddr'), '192.168.1.1');
  });
});
