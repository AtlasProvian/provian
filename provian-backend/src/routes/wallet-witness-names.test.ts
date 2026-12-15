/**
 * POST /v1/wallet/witness-names — a witness or signer by its owner's PUBLIC profile name, and
 * nothing else. Each guard ships with its RED control in this suite:
 *   - a device whose owner has no public profile (none, inactive, hidden) gets no name;
 *   - an id claimed by two owners gets no name;
 *   - no other profile field, address, wallet id or user id ever appears in the answer;
 *   - a malformed body, too many ids or a prototype key is refused.
 */
import crypto from 'crypto';
import express from 'express';
import request from 'supertest';
import type { Firestore } from 'firebase-admin/firestore';
import { createFakeFirestore } from '../core/pvt/__test-helpers__/fake-firestore';
import { createWalletWitnessNamesRouter } from './wallet-witness-names';
import { WITNESS_NAMES_MAX_IDS, parseWitnessNameIds } from '../core/commons/witness-names';

const TPM_KEY = 'a'.repeat(64);
const APP_ATTEST_SIGNER = 'b'.repeat(64);
const APP_ATTEST_KEY_ID = 'AAAAkeyid==';
const SECRET_ADDRESS = '0x1111111111111111111111111111111111111111';

function setup(hidden: ReadonlySet<string> = new Set()): { app: express.Express; db: Firestore } {
  const db = createFakeFirestore() as unknown as Firestore;
  const app = express();
  app.use(express.json());
  const authenticate: express.RequestHandler = (req, res, next) => {
    if (req.headers.authorization !== 'Bearer wallet') { res.status(401).json({ error: 'Authentication required' }); return; }
    (req as unknown as { user: { id: string } }).user = { id: 'viewer' };
    next();
  };
  app.use('/v1/wallet', createWalletWitnessNamesRouter({
    db: db as never,
    authenticate,
    isHidden: async (id) => hidden.has(id),
  }));
  return { app, db };
}

async function seed(db: Firestore): Promise<void> {
  const profile = (id: string, name: string, over: Record<string, unknown> = {}) => db.collection('commons_profiles').doc(id).set({
    wallet_id: id, participant_type: 'human', display_name: name, status: 'active', bio: 'private-ish bio',
    location: { city: 'Somewhere' }, owner_wallet_id: 'ow_secret', ...over,
  });
  await profile('user_alice', 'Alice Example');
  await profile('agent_wallet_1', 'Atlas Helper', { participant_type: 'agent' });
  await profile('user_inactive', 'Gone Person', { status: 'inactive' });
  await profile('user_hidden', 'Hidden Person');
  // Machines: a person's, an agent's, one with no profile, one whose owner is inactive, one hidden.
  await db.collection('devices').doc('dev_alice').set({ owner_type: 'human', owner_user_id: 'user_alice', owner_wallet_id: 'w_alice', status: 'active', address: SECRET_ADDRESS });
  await db.collection('devices').doc('dev_agent').set({ owner_type: 'agent', owner_wallet_id: 'agent_wallet_1', owner_user_id: 'agent_user', status: 'active' });
  await db.collection('devices').doc('dev_noprofile').set({ owner_type: 'human', owner_user_id: 'user_without_profile', status: 'active' });
  await db.collection('devices').doc('dev_inactive').set({ owner_type: 'human', owner_user_id: 'user_inactive', status: 'active' });
  await db.collection('devices').doc('dev_hidden').set({ owner_type: 'human', owner_user_id: 'user_hidden', status: 'active' });
  await db.collection('devices').doc('dev_tpm').set({ owner_type: 'agent', owner_wallet_id: 'agent_wallet_1', status: 'active', hardware_key: { scheme: 'tpm2_quote', ak_spki_sha256: TPM_KEY }, hardware_key_spki_sha256: TPM_KEY });
  // A phone bound by Alice; a device id two people claim.
  await db.collection('phone_device_keys_v1').doc('user_alice__phone_1').set({ owner_type: 'human', owner_user_id: 'user_alice', device_id: 'phone_1', status: 'active' });
  await db.collection('phone_device_keys_v1').doc('user_alice__shared').set({ owner_type: 'human', owner_user_id: 'user_alice', device_id: 'shared_id', status: 'active' });
  await db.collection('devices').doc('shared_id').set({ owner_type: 'agent', owner_wallet_id: 'agent_wallet_1', status: 'active' });
  // Alice's App Attest key, with its owner record.
  await db.collection('app_attest_keys_v1').doc('user_alice__k').set({ user_id: 'user_alice', key_id: APP_ATTEST_KEY_ID, signer_key_sha256: APP_ATTEST_SIGNER });
  await db.collection('app_attest_key_owner_v1').doc(crypto.createHash('sha256').update(APP_ATTEST_KEY_ID, 'utf8').digest('hex')).set({ key_id: APP_ATTEST_KEY_ID, user_id: 'user_alice' });
}

async function ask(app: express.Express, ids: unknown) {
  return request(app).post('/v1/wallet/witness-names').set('Authorization', 'Bearer wallet').send({ ids });
}

describe('POST /v1/wallet/witness-names', () => {
  it('names a device, a phone, a TPM key and an App Attest key by the owner’s public profile name', async () => {
    const { app, db } = setup(new Set(['user_hidden']));
    await seed(db);
    const res = await ask(app, ['dev_alice', 'dev_agent', 'phone_1', TPM_KEY, APP_ATTEST_SIGNER]);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ names: {
      dev_alice: 'Alice Example', dev_agent: 'Atlas Helper', phone_1: 'Alice Example', [TPM_KEY]: 'Atlas Helper', [APP_ATTEST_SIGNER]: 'Alice Example',
    } });
  });

  it('RED: a device whose owner has no public profile gets no name (none, inactive, hidden, unknown id)', async () => {
    const { app, db } = setup(new Set(['user_hidden']));
    await seed(db);
    const res = await ask(app, ['dev_noprofile', 'dev_inactive', 'dev_hidden', 'no_such_device', 'c'.repeat(64), 'dev_alice']);
    expect(res.status).toBe(200);
    // The control: the same call names the one public owner, so the empty answers are not an empty endpoint.
    expect(res.body).toEqual({ names: { dev_alice: 'Alice Example' } });
  });

  it('RED: an id two owners claim gets no name', async () => {
    const { app, db } = setup();
    await seed(db);
    const res = await ask(app, ['shared_id', 'phone_1']);
    expect(res.body).toEqual({ names: { phone_1: 'Alice Example' } });
  });

  it('RED: no non-public field ever appears in the answer', async () => {
    const { app, db } = setup();
    await seed(db);
    const res = await ask(app, ['dev_alice', 'dev_agent', TPM_KEY, APP_ATTEST_SIGNER]);
    const text = JSON.stringify(res.body);
    expect(Object.keys(res.body)).toEqual(['names']);
    for (const secret of ['user_alice', 'w_alice', 'agent_wallet_1', 'agent_user', 'ow_secret', SECRET_ADDRESS, 'private-ish bio', 'Somewhere', APP_ATTEST_KEY_ID, 'active']) {
      expect(text).not.toContain(secret);
    }
    // every value is exactly a public display name
    for (const v of Object.values(res.body.names as Record<string, string>)) expect(['Alice Example', 'Atlas Helper']).toContain(v);
  });

  it('a disabled App Attest key names no one', async () => {
    const { app, db } = setup();
    await seed(db);
    await db.collection('app_attest_keys_v1').doc('user_alice__k').set({ user_id: 'user_alice', key_id: APP_ATTEST_KEY_ID, signer_key_sha256: APP_ATTEST_SIGNER, disabled_at_ms: 1 });
    expect((await ask(app, [APP_ATTEST_SIGNER])).body).toEqual({ names: {} });
  });

  it('requires wallet auth', async () => {
    const { app } = setup();
    const res = await request(app).post('/v1/wallet/witness-names').send({ ids: ['dev_alice'] });
    expect(res.status).toBe(401);
  });

  it('RED: a malformed body, too many ids, a bad id or a prototype key is refused 400', async () => {
    const { app } = setup();
    expect((await ask(app, [])).status).toBe(400);
    expect((await ask(app, 'dev_alice')).status).toBe(400);
    expect((await ask(app, Array.from({ length: WITNESS_NAMES_MAX_IDS + 1 }, (_, i) => `dev_${i}`))).status).toBe(400);
    expect((await ask(app, ['has space'])).status).toBe(400);
    expect((await ask(app, ['__proto__'])).status).toBe(400);
    expect((await ask(app, ['.'])).status).toBe(400);
    expect((await ask(app, ['..'])).status).toBe(400);
    expect(parseWitnessNameIds({ ids: Array.from({ length: WITNESS_NAMES_MAX_IDS }, (_, i) => `dev_${i}`) })).toHaveLength(WITNESS_NAMES_MAX_IDS);
  });

  it('RED (L-3): enforces per-user rate limit when cache is supplied', async () => {
    const db = createFakeFirestore() as unknown as Firestore;
    const app = express().use(express.json()).use('/v1/wallet', createWalletWitnessNamesRouter({
      db: db as never,
      authenticate: (req, _res, next) => { (req as unknown as { user: { id: string } }).user = { id: 'viewer' }; next(); },
      cache: { checkRateLimit: async () => ({ allowed: false, retryAfter: 12 }) },
    }));
    const res = await request(app).post('/v1/wallet/witness-names').send({ ids: ['dev_alice'] });
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('12');
  });
});
