/**
 * POST /v1/wallet/present/deliver on the REAL createWalletPresentationRouter: the response contract
 * the web app reads (the shared gate-wire answer fields beside the earlier ones), and the delivery
 * deadline counted from the request's arrival at the route, the wallet lookup included.
 */
import crypto from 'crypto';
import { describe, it, expect } from '@jest/globals';
import express from 'express';
import request from 'supertest';
import type { Firestore } from 'firebase-admin/firestore';
import { createWalletPresentationRouter } from './wallet-presentation';
import { createFakeFirestore } from '../core/pvt/__test-helpers__/fake-firestore';
import { challengeSigningString, type RequesterJwk } from '../core/presentation/challenge';
import { COMMONS_PRESENTATIONS_COLLECTION, encodePresentationToken, type Presentation } from '../core/presentation/types';
import { deliverToReturnAddress, type ReturnPostResult } from '../core/presentation/return-delivery';
import { RETURN_DELIVERY_DEADLINE_MS } from '../core/presentation/gate-wire';

const SEED = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
const KEY = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), SEED]), format: 'der', type: 'pkcs8' });
const KEYS: RequesterJwk[] = [{ kty: 'OKP', crv: 'Ed25519', x: 'A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg', kid: 'k1' }];
const CHAL = 'c'.repeat(64);
const BURN = 'b'.repeat(64);

function envelope() {
  const fields = { audience: 'gate.example.com', challenge: CHAL, issuedAt: 1790000000, expiresAt: 1790000900,
    requester: { type: 'domain' as const, id: 'gate.example.com', kid: 'k1' }, return: 'https://gate.example.com/gates/onboarding/decide' };
  const sig = crypto.sign(null, Buffer.from(challengeSigningString(fields), 'utf8'), KEY).toString('base64url');
  return { v: 1, ...fields, sig };
}
const token = () => encodePresentationToken({ tier: 'reputation',
  payload: { jti: 'pres_1', burn_id: BURN, chal: CHAL, aud: 'gate.example.com' } } as unknown as Presentation);

/** A relay whose wallet lookup takes `walletLookupMs` and key fetch `keysMs` on the injected clock. */
function relay(opts: { walletLookupMs: number; keysMs: number; answer: ReturnPostResult }) {
  const clock = { t: 5_000_000 };
  const fake = createFakeFirestore();
  fake.store.set('wallets/w_me', { user_id: 'user_a', type: 'human', address: '0x' + '3'.repeat(40) });
  fake.store.set(`${COMMONS_PRESENTATIONS_COLLECTION}/${BURN}`, {
    wallet_id: 'w_me', presentation_id: 'pres_1', challenge_sha256: crypto.createHash('sha256').update(CHAL).digest('hex'),
    requester_type: 'domain', requester_id: 'gate.example.com',
  });
  const db = {
    collection: (name: string) => {
      if (name === 'wallets') clock.t += opts.walletLookupMs;
      return (fake as unknown as Firestore).collection(name);
    },
  } as unknown as Firestore;
  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => { (req as unknown as { user: { id: string } }).user = { id: 'user_a' }; next(); });
  app.use('/v1/wallet', createWalletPresentationRouter({
    db,
    fetchRequesterKeys: async () => { clock.t += opts.keysMs; return KEYS; },
    returnDelivery: {
      nowMs: () => clock.t,
      nowSeconds: () => 1790000100,
      resolveHostname: async () => ['93.184.216.34'],
      post: async () => opts.answer,
    },
  }));
  return { app, db, clock };
}

describe('POST /v1/wallet/present/deliver', () => {
  it('success carries ok, delivered, status, answer, decision, reasons and repeat', async () => {
    const { app } = relay({ walletLookupMs: 0, keysMs: 0, answer: { kind: 'answer', status: 403, text: 'Not on the list' } });
    const res = await request(app).post('/v1/wallet/present/deliver').send({ token: token(), challenge_envelope: envelope() });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true, delivered: true, status: 403, answer: null, decision: 'block', reasons: ['Not on the list'], repeat: false });
  });

  it('a failure carries ok, delivered false, the error and the status when there is one', async () => {
    const big = relay({ walletLookupMs: 0, keysMs: 0, answer: { kind: 'answer', status: 200, text: null } });
    expect((await request(big.app).post('/v1/wallet/present/deliver').send({ token: token(), challenge_envelope: envelope() })).body)
      .toEqual({ ok: true, delivered: false, error: 'answer_too_large', status: 200 });
    const down = relay({ walletLookupMs: 0, keysMs: 0, answer: { kind: 'unreachable' } });
    expect((await request(down.app).post('/v1/wallet/present/deliver').send({ token: token(), challenge_envelope: envelope() })).body)
      .toEqual({ ok: true, delivered: false, error: 'return_unreachable' });
  });

  it('the deadline counts the route\'s own wallet lookup; RED: counted from the delivery\'s start, the same request delivers', async () => {
    const slow = { walletLookupMs: 14_000, keysMs: 1_500, answer: { kind: 'answer', status: 200, text: '{"decision":"allow"}' } as ReturnPostResult };
    const { app } = relay(slow);
    const res = await request(app).post('/v1/wallet/present/deliver').send({ token: token(), challenge_envelope: envelope() });
    expect(res.body).toEqual({ ok: true, delivered: false, error: 'deadline' });
    expect(14_000 + 1_500).toBeGreaterThan(RETURN_DELIVERY_DEADLINE_MS);
    // RED control: the same slow key fetch with the clock started after the wallet lookup delivers.
    const control = relay(slow);
    control.clock.t += slow.walletLookupMs;
    const r = await deliverToReturnAddress({
      db: control.db,
      fetchRequesterKeys: async () => { control.clock.t += slow.keysMs; return KEYS; },
      nowMs: () => control.clock.t, nowSeconds: () => 1790000100,
      resolveHostname: async () => ['93.184.216.34'], post: async () => slow.answer,
    }, 'w_me', { token: token(), challenge_envelope: envelope() });
    expect(r).toMatchObject({ delivered: true, decision: 'allow' });
  });
});
