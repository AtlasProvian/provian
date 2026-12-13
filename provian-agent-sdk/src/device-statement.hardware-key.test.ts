/**
 * Registering a TPM attestation key — the nonce the relay checks, the one-time marker, and RED controls:
 * no TPM → refused before any request; a refusal from the relay never writes the marker.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { createHash } from 'crypto';
import { appendHardwareKeyMarker, hardwareKeyRegistrationNonceHex, readDeviceStatementCredentials, registerTpmHardwareKey } from './device-statement';

let dir: string;
let file: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-hwkey-'));
  file = path.join(dir, 'credentials');
  fs.writeFileSync(file, 'PROVIAN_DEVICE_KEY=dk_1\nPROVIAN_DEVICE_SECRET=ds_1\nPROVIAN_RELAY_URL=https://relay.test\nPROVIAN_DEVICE_ID=dev_1\nPROVIAN_OWNER_TYPE=agent\n', { mode: 0o600 });
});

const quote = async (nonceHex: string) => ({ scheme: 'tpm2_quote' as const, nonce_binding: 'body_sha256' as const, quote: `q:${nonceHex}`, signature: 's', ak_public: 'a', ak_cert_chain: ['leaf'] });

describe('registerTpmHardwareKey', () => {
  it('quotes over sha256("provian-device-hardware-key-v1\\n<device_id>") — the relay recomputes exactly this', () => {
    expect(hardwareKeyRegistrationNonceHex('dev_1')).toBe(createHash('sha256').update('provian-device-hardware-key-v1\ndev_1').digest('hex'));
  });

  it('registers once, writes the marker, and the statement source then reads it', async () => {
    let sent: { url: string; body: Record<string, unknown>; auth: string } | null = null;
    const fetchImpl = (async (url: string, init: { body: string; headers: Record<string, string> }) => {
      sent = { url, body: JSON.parse(init.body), auth: init.headers.Authorization };
      return { status: 201, json: async () => ({ hardware_key: { ak_spki_sha256: 'f'.repeat(64) } }) };
    }) as unknown as typeof fetch;
    const r = await registerTpmHardwareKey({ credentialsPath: file, quote, fetchImpl });
    expect(r).toEqual({ registered: true, ak_spki_sha256: 'f'.repeat(64) });
    expect(sent!.url).toBe('https://relay.test/v1/devices/me/hardware-key');
    expect(sent!.auth).toBe('DeviceKey dk_1:ds_1');
    expect(sent!.body.quote).toBe(`q:${hardwareKeyRegistrationNonceHex('dev_1')}`);
    expect(readDeviceStatementCredentials(file)?.hardwareKey).toBe('tpm2_quote');
    appendHardwareKeyMarker(file);
    expect(fs.readFileSync(file, 'utf8').match(/PROVIAN_HARDWARE_KEY/g)).toHaveLength(1);
  });

  it('RED: a relay refusal never writes the marker', async () => {
    const fetchImpl = (async () => ({ status: 409, json: async () => ({ error: 'hardware_key_already_registered' }) })) as unknown as typeof fetch;
    expect(await registerTpmHardwareKey({ credentialsPath: file, quote, fetchImpl })).toEqual({ registered: false, ak_spki_sha256: null, reason: 'hardware_key_already_registered' });
    expect(readDeviceStatementCredentials(file)?.hardwareKey).toBeUndefined();
  });

  it('RED: no TPM is refused before any request is sent', async () => {
    let called = false;
    const fetchImpl = (async () => { called = true; return { status: 201, json: async () => ({}) }; }) as unknown as typeof fetch;
    await expect(registerTpmHardwareKey({ credentialsPath: file, quote: async () => null, fetchImpl })).rejects.toMatchObject({ code: 'TPM_UNAVAILABLE' });
    expect(called).toBe(false);
  });
});
