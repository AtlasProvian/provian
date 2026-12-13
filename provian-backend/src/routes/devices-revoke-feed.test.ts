/**
 * Device revocation reaches the standing feed in the revoking commit: the device's status and its
 * `device_revoked` event land together or not at all. RED controls: a failed feed write leaves the
 * device active; an already-revoked device stages nothing.
 */
import express, { type Request } from 'express';
import type { Firestore } from 'firebase-admin/firestore';
import { describe, expect, it, jest, beforeEach, afterAll } from '@jest/globals';
import request from 'supertest';

jest.mock('../core/meter/meter-relay-authored', () => ({
  advanceRelayAct: jest.fn(async () => ({ intake: null })),
  priceRelayAct: jest.fn(async () => undefined),
  readRelayActIntake: jest.fn(async () => null),
}));

import { createDeviceRouter } from './devices';
import { createFakeFirestore } from '../core/pvt/__test-helpers__/fake-firestore';
import { deviceRef, presenterHandle, STANDING_HANDLE_SECRET_ENV } from '../core/standing-feed/handles';

const SECRET = '12'.repeat(32);

function seed(db: ReturnType<typeof createFakeFirestore>, ownerType: 'agent' | 'human', status = 'active'): void {
  db.store.set('devices/dev_1', {
    device_id: 'dev_1', device_name: 'Laptop', device_type: 'coding_workstation', platform: 'test',
    owner_wallet_id: ownerType === 'agent' ? 'wallet_aw_1' : 'wallet_h1',
    owner_user_id: ownerType === 'agent' ? 'wallet_aw_1' : 'user_1',
    owner_address: '0x1111111111111111111111111111111111111111', owner_type: ownerType,
    attestation_capability: 'software', status, created_at: 1,
  });
  if (ownerType === 'agent') db.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext', rotation_count: 3 });
}

function appFor(db: ReturnType<typeof createFakeFirestore>, ownerType: 'agent' | 'human') {
  const app = express();
  app.use(express.json());
  app.use((req: Request, _res, next) => {
    if (ownerType === 'agent') req.agentWallet = { id: 'wallet_aw_1' } as unknown as NonNullable<Request['agentWallet']>;
    else req.user = { id: 'user_1', device_id: 'auth_device' } as unknown as NonNullable<Request['user']>;
    next();
  });
  app.use(createDeviceRouter({
    db: db as unknown as Firestore,
    cache: { checkRateLimit: async () => ({ allowed: true }), get: async () => null, set: async () => undefined, del: async () => undefined } as never,
    peBuffer: { enqueue: jest.fn() } as never,
    recordPEAccrual: jest.fn(async () => undefined) as never,
  }));
  return app;
}

const feed = (db: ReturnType<typeof createFakeFirestore>) =>
  [...db.store.entries()].filter(([k]) => k.startsWith('standing_feed_events_v1/')).map(([, v]) => v);

describe('device revocation stages device_revoked in the same commit', () => {
  const saved = process.env[STANDING_HANDLE_SECRET_ENV];
  beforeEach(() => { process.env[STANDING_HANDLE_SECRET_ENV] = SECRET; });
  afterAll(() => { if (saved === undefined) delete process.env[STANDING_HANDLE_SECRET_ENV]; else process.env[STANDING_HANDLE_SECRET_ENV] = saved; });

  it('an agent device: handle at the agent rotation count, device_ref of the device', async () => {
    const db = createFakeFirestore();
    seed(db, 'agent');
    const res = await request(appFor(db, 'agent')).delete('/dev_1');
    expect(res.status).toBe(200);
    expect(db.store.get('devices/dev_1')?.status).toBe('revoked');
    const events = feed(db);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      kind: 'device_revoked',
      handle: presenterHandle(Buffer.from(SECRET, 'hex'), 'wallet_aw_1', 3),
      device_ref: deviceRef(Buffer.from(SECRET, 'hex'), 'dev_1'),
      sequenced: false,
    });
  });

  it('a person device: the wallets/ doc id at epoch 0', async () => {
    const db = createFakeFirestore();
    seed(db, 'human');
    expect((await request(appFor(db, 'human')).delete('/dev_1')).status).toBe(200);
    expect(feed(db)[0].handle).toBe(presenterHandle(Buffer.from(SECRET, 'hex'), 'wallet_h1', 0));
  });

  it('RED: a failed feed write leaves the device active; a revoked device stages nothing', async () => {
    const failing = createFakeFirestore({ failTxnWriteTo: 'standing_feed_events_v1' });
    seed(failing, 'human');
    expect((await request(appFor(failing, 'human')).delete('/dev_1')).status).toBe(500);
    expect(failing.store.get('devices/dev_1')?.status).toBe('active');
    expect(feed(failing)).toHaveLength(0);

    const db = createFakeFirestore();
    seed(db, 'human', 'revoked');
    expect((await request(appFor(db, 'human')).delete('/dev_1')).status).toBe(400);
    expect(feed(db)).toHaveLength(0);
  });
});
