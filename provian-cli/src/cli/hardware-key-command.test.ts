import { describe, it, expect, vi, beforeEach } from 'vitest';

const { register, registerSe, registerTpmKey, ensure } = vi.hoisted(() => ({
  register: vi.fn(async () => ({ registered: true, ak_spki_sha256: 'f'.repeat(64) })),
  registerSe: vi.fn(async () => ({ registered: true })),
  registerTpmKey: vi.fn(async () => ({ registered: true })),
  ensure: vi.fn(async () => ({ status: 'registered', scheme: 'tpm_p256' })),
}));
vi.mock('@provian/agent-sdk', async (orig) => ({
  ...(await orig<typeof import('@provian/agent-sdk')>()),
  registerTpmHardwareKey: register,
  registerSecureEnclaveHardwareKey: registerSe,
  registerTpmP256HardwareKey: registerTpmKey,
  ensureDeviceStatementKey: ensure,
}));

import { cmdHardwareKey } from './commons-institutions-commands';

const USAGE = 'provian hardware-key [--secure-enclave | --tpm | --tpm-key]';
const all = [register, registerSe, registerTpmKey, ensure];

describe('provian hardware-key', () => {
  beforeEach(() => { for (const f of all) f.mockClear(); });

  it('with no flag it registers the strongest key this machine has, and nothing else', async () => {
    expect(await cmdHardwareKey({})).toEqual({ status: 'registered', scheme: 'tpm_p256' });
    expect(ensure).toHaveBeenCalledTimes(1);
    expect(register).not.toHaveBeenCalled();
    expect(registerSe).not.toHaveBeenCalled();
    expect(registerTpmKey).not.toHaveBeenCalled();
  });

  it('--tpm registers the TPM attestation key; --tpm-key a TPM-resident key; --secure-enclave a Secure Enclave key', async () => {
    expect(await cmdHardwareKey({ tpm: true })).toEqual({ registered: true, ak_spki_sha256: 'f'.repeat(64) });
    expect(await cmdHardwareKey({ 'tpm-key': true })).toEqual({ registered: true });
    expect(await cmdHardwareKey({ 'secure-enclave': true })).toEqual({ registered: true });
    expect([register, registerTpmKey, registerSe].map((f) => f.mock.calls.length)).toEqual([1, 1, 1]);
    expect(ensure).not.toHaveBeenCalled();
  });

  it('RED: two flags at once, or --help, register nothing; the usage is shown', async () => {
    expect(await cmdHardwareKey({ tpm: true, 'secure-enclave': true })).toMatchObject({ usage: USAGE });
    expect(await cmdHardwareKey({ tpm: true, 'tpm-key': true })).toMatchObject({ usage: USAGE });
    expect(await cmdHardwareKey({ help: true })).toMatchObject({ usage: USAGE });
    for (const f of all) expect(f).not.toHaveBeenCalled();
  });
});
