import { describe, it, expect, vi } from 'vitest';

const { register, registerSe } = vi.hoisted(() => ({
  register: vi.fn(async () => ({ registered: true, ak_spki_sha256: 'f'.repeat(64) })),
  registerSe: vi.fn(async () => ({ registered: true })),
}));
vi.mock('@provian/agent-sdk', async (orig) => ({ ...(await orig<typeof import('@provian/agent-sdk')>()), registerTpmHardwareKey: register, registerSecureEnclaveHardwareKey: registerSe }));

import { cmdHardwareKey } from './commons-institutions-commands';

describe('provian hardware-key', () => {
  it('--tpm registers the TPM attestation key', async () => {
    expect(await cmdHardwareKey({ tpm: true })).toEqual({ registered: true, ak_spki_sha256: 'f'.repeat(64) });
    expect(register).toHaveBeenCalledTimes(1);
  });
  it('RED: without --tpm nothing is registered; the usage is shown', async () => {
    register.mockClear();
    const r = await cmdHardwareKey({});
    expect(r).toMatchObject({ usage: 'provian hardware-key --tpm | --secure-enclave' });
    expect(register).not.toHaveBeenCalled();
  });
  it('--secure-enclave registers a Secure Enclave statement key; RED: both flags at once register nothing', async () => {
    register.mockClear();
    expect(await cmdHardwareKey({ 'secure-enclave': true })).toEqual({ registered: true });
    expect(registerSe).toHaveBeenCalledTimes(1);
    registerSe.mockClear();
    expect(await cmdHardwareKey({ tpm: true, 'secure-enclave': true })).toMatchObject({ usage: 'provian hardware-key --tpm | --secure-enclave' });
    expect(register).not.toHaveBeenCalled();
    expect(registerSe).not.toHaveBeenCalled();
  });
});
