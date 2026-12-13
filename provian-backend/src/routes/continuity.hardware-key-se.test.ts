/**
 * POST /v1/devices/me/hardware-key, scheme secure_enclave_p256: a statement-only Secure Enclave key
 * for a device that authenticates by bearer. Proven by a P-256 signature over the registration tag
 * and the device id; one key per device, for good; only for an active device that does not already
 * sign with the Secure Enclave. Each refusal has its RED control here.
 */
import { describe, it, expect, jest } from '@jest/globals';

// Attach req.device from a test header: this suite tests the route, not the device signature.
jest.mock('./middleware/device-auth', () => ({
  createDeviceAuthMiddleware: () => (req: { headers: Record<string, unknown>; device?: unknown }, _res: unknown, next: () => void) => {
    const id = req.headers['x-test-device'];
    if (typeof id === 'string' && id.length > 0) req.device = { device_id: id, owner_type: 'agent', owner_wallet_id: 'wallet_aw_t' };
    next();
  },
}));

import crypto from 'crypto';
import express from 'express';
import request from 'supertest';
import type { Firestore } from 'firebase-admin/firestore';
import { createDeviceHardwareKeyRouter, HARDWARE_KEY_REGISTRATION_TAG } from './continuity';
import { createFakeFirestore } from '../core/pvt/__test-helpers__/fake-firestore';

const DEVICE = 'dev_' + 'ab'.repeat(32);

function keyPair(): { pub: string; sign: (message: string) => string } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const pub = '04' + Buffer.from(jwk.x, 'base64url').toString('hex') + Buffer.from(jwk.y, 'base64url').toString('hex');
  const sign = (message: string): string =>
    crypto.sign('sha256', Buffer.from(message, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  return { pub, sign };
}

function build(device: Record<string, unknown> | null) {
  const db = createFakeFirestore();
  if (device) db.store.set(`devices/${DEVICE}`, device);
  const app = express();
  app.use(express.json());
  app.use('/v1/devices', createDeviceHardwareKeyRouter({ db: db as unknown as Firestore }));
  const post = (body: Record<string, unknown>) => request(app).post('/v1/devices/me/hardware-key').set('x-test-device', DEVICE).send(body);
  const stored = () => (db.store.get(`devices/${DEVICE}`) as Record<string, unknown> | undefined)?.hardware_key;
  return { post, stored };
}

const proof = (k: ReturnType<typeof keyPair>, deviceId = DEVICE) => ({
  scheme: 'secure_enclave_p256', public_key: k.pub, signature: k.sign(`${HARDWARE_KEY_REGISTRATION_TAG}\n${deviceId}`),
});

describe('statement-only Secure Enclave key registration', () => {
  it('an active bearer device registers a key proven by its signature, once', async () => {
    const t = build({ status: 'active', signing_method: 'bearer' });
    const k = keyPair();
    const res = await t.post(proof(k));
    expect(res.status).toBe(201);
    expect(t.stored()).toMatchObject({ scheme: 'secure_enclave_p256', public_key: k.pub });
  });

  it('a TPM-resident key registers the same way, under its own scheme', async () => {
    const t = build({ status: 'active', signing_method: 'bearer' });
    const k = keyPair();
    const res = await t.post({ ...proof(k), scheme: 'tpm_p256' });
    expect(res.status).toBe(201);
    expect(t.stored()).toMatchObject({ scheme: 'tpm_p256', public_key: k.pub });
    expect((await t.post({ ...proof(keyPair()), scheme: 'tpm_p256' })).status).toBe(409);
  });

  it('RED: a second key is refused (write-once) and the first stays', async () => {
    const t = build({ status: 'active', signing_method: 'bearer' });
    const first = keyPair();
    expect((await t.post(proof(first))).status).toBe(201);
    const res = await t.post(proof(keyPair()));
    expect(res.status).toBe(409);
    expect(res.body.error).toBe('hardware_key_already_registered');
    expect(t.stored()).toMatchObject({ public_key: first.pub });
  });

  it('RED: a device that already signs with the Secure Enclave gets no second statement key', async () => {
    const t = build({ status: 'active', signing_method: 'secure_enclave_p256' });
    const res = await t.post(proof(keyPair()));
    expect(res.status).toBe(409);
    expect(res.body.error).toBe('hardware_key_already_registered');
    expect(t.stored()).toBeUndefined();
  });

  it('RED: a signature by a different key, or over another device id, is refused and nothing is stored', async () => {
    const t = build({ status: 'active', signing_method: 'bearer' });
    const k = keyPair();
    const other = keyPair();
    const foreign = await t.post({ scheme: 'secure_enclave_p256', public_key: k.pub, signature: other.sign(`${HARDWARE_KEY_REGISTRATION_TAG}\n${DEVICE}`) });
    expect(foreign.status).toBe(400);
    expect(foreign.body.error).toBe('hardware_key_not_verified');
    const wrongDevice = await t.post(proof(k, 'dev_' + 'cd'.repeat(32)));
    expect(wrongDevice.status).toBe(400);
    expect(wrongDevice.body.error).toBe('hardware_key_not_verified');
    expect(t.stored()).toBeUndefined();
  });

  it('RED: a revoked device cannot register a key', async () => {
    const t = build({ status: 'revoked', signing_method: 'bearer' });
    const res = await t.post(proof(keyPair()));
    expect(res.status).toBe(409);
    expect(res.body.error).toBe('device_revoked');
    expect(t.stored()).toBeUndefined();
  });

  it('RED: a key not in uncompressed hex is refused by its shape, even with a signature that verifies', async () => {
    const t = build({ status: 'active', signing_method: 'bearer' });
    const k = keyPair();
    const sig = k.sign(`${HARDWARE_KEY_REGISTRATION_TAG}\n${DEVICE}`);
    const y = Buffer.from(k.pub.slice(66), 'hex');
    const compressed = ((y[y.length - 1] & 1) === 0 ? '02' : '03') + k.pub.slice(2, 66);
    for (const public_key of [compressed, k.pub + 'zz']) {
      const res = await t.post({ scheme: 'secure_enclave_p256', public_key, signature: sig });
      expect(res.status).toBe(400);
      expect(res.body.error).toMatch(/uncompressed hex/);
    }
    expect(t.stored()).toBeUndefined();
  });
});
