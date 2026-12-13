import { describe, it, expect, vi } from 'vitest';

const { register } = vi.hoisted(() => ({ register: vi.fn(async () => ({ registered: true, ak_spki_sha256: 'f'.repeat(64) })) }));
vi.mock('@provian/agent-sdk', async (orig) => ({ ...(await orig<typeof import('@provian/agent-sdk')>()), registerTpmHardwareKey: register }));

import { cmdHardwareKey } from './commons-institutions-commands';

describe('provian hardware-key', () => {
  it('--tpm registers the TPM attestation key', async () => {
    expect(await cmdHardwareKey({ tpm: true })).toEqual({ registered: true, ak_spki_sha256: 'f'.repeat(64) });
    expect(register).toHaveBeenCalledTimes(1);
  });
  it('RED: without --tpm nothing is registered; the usage is shown', async () => {
    register.mockClear();
    const r = await cmdHardwareKey({});
    expect(r).toMatchObject({ usage: 'provian hardware-key --tpm' });
    expect(register).not.toHaveBeenCalled();
  });
});
