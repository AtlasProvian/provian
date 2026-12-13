/**
 * Registering a TPM attestation key — the nonce the relay checks, the one-time marker, and RED controls:
 * no TPM → refused before any request; a refusal from the relay never writes the marker.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { createHash } from 'crypto';
import { p256 } from '@noble/curves/p256';
import { appendHardwareKeyMarker, hardwareKeyRegistrationNonceHex, readDeviceStatementCredentials, registerSecureEnclaveHardwareKey, registerTpmHardwareKey, resolveDeviceStatementSource } from './device-statement';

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

describe('registerSecureEnclaveHardwareKey', () => {
  // A stand-in for provian-se-sign: a P-256 key that signs the 32-byte hash it is given.
  const priv = p256.utils.randomPrivateKey();
  const pubHex = Buffer.from(p256.getPublicKey(priv, false)).toString('hex');
  const run = (_b: string, args: string[]): string => {
    if (args[0] === '--generate') return JSON.stringify({ publicKeyX: pubHex.slice(2, 66), publicKeyY: pubHex.slice(66) });
    const hash = args[args.indexOf('--hash') + 1];
    const sig = p256.sign(hash, priv, { prehash: false, lowS: true });
    return JSON.stringify({ r: sig.r.toString(16).padStart(64, '0'), s: sig.s.toString(16).padStart(64, '0') });
  };

  it('proves the key over the registration nonce, records scheme and alias, and statements then use it', async () => {
    let sent: { body: Record<string, unknown> } | null = null;
    const fetchImpl = (async (_url: string, init: { body: string }) => {
      sent = { body: JSON.parse(init.body) };
      return { status: 201, json: async () => ({}) };
    }) as unknown as typeof fetch;
    const r = await registerSecureEnclaveHardwareKey({ credentialsPath: file, seSignBinary: '/bin/se', run, keyAlias: 'provian-statement-t1', fetchImpl });
    expect(r).toEqual({ registered: true });
    expect(sent!.body.scheme).toBe('secure_enclave_p256');
    expect(sent!.body.public_key).toBe(pubHex);
    const sig = Buffer.from(sent!.body.signature as string, 'base64url');
    const digest = createHash('sha256').update('provian-device-hardware-key-v1\ndev_1').digest();
    expect(p256.verify(sig, digest, Buffer.from(pubHex, "hex"), { prehash: false })).toBe(true);
    const creds = readDeviceStatementCredentials(file);
    expect(creds).toMatchObject({ hardwareKey: 'secure_enclave_p256', hardwareKeyAlias: 'provian-statement-t1' });
    const source = resolveDeviceStatementSource({ walletId: 'aw_1', readCredentials: () => ({ ...creds!, agentWalletId: 'aw_1' }), seSignBinary: '/bin/se', platform: 'darwin', env: {} });
    expect(source?.scheme).toBe('secure_enclave_p256');
    expect(await registerSecureEnclaveHardwareKey({ credentialsPath: file, seSignBinary: '/bin/se', run, fetchImpl })).toEqual({ registered: false, reason: 'hardware_key_already_registered' });
  });

  it('RED: a relay refusal never writes the marker; RED: a marker without an alias names no key', async () => {
    const fetchImpl = (async () => ({ status: 400, json: async () => ({ error: 'hardware_key_not_verified', reason: 'signature_invalid' }) })) as unknown as typeof fetch;
    expect(await registerSecureEnclaveHardwareKey({ credentialsPath: file, seSignBinary: '/bin/se', run, fetchImpl })).toEqual({ registered: false, reason: 'signature_invalid' });
    expect(readDeviceStatementCredentials(file)?.hardwareKey).toBeUndefined();
    fs.appendFileSync(file, 'PROVIAN_HARDWARE_KEY=secure_enclave_p256\n');
    expect(readDeviceStatementCredentials(file)?.hardwareKey).toBeUndefined();
  });
});
