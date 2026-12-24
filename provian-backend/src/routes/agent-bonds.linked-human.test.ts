/**
 * A person signed in with their own wallet, on GET /v1/bonds/:agentId and /v1/bonds/claim/:claimId.
 *
 * The human linked to either party's agent reads the whole claim. Any other person gets exactly what
 * the public gets. The agent-key and public answers are held by agent-bonds.public-reads.test.ts.
 */
import { createHash, createHmac, randomUUID } from 'crypto';
import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import express from 'express';
import request from 'supertest';

jest.mock('../core/protocol/runtime', () => ({ currentProtocolDeployment: jest.fn(async () => { const fixture = require('../__test-helpers__/protocol-fixture').protocolDeploymentFixture; return { ...fixture, addresses: { ...fixture.addresses } }; }) }));
jest.mock('../core/jurisdiction/mint-compliance', () => ({ observeActorSession: jest.fn() }));

import type { AgentBankDeps } from '../core/agent-bank/types';
import { walletReadPasses } from '../core/auth/read-pass';
import { createFakeFirestore, type FakeFirestore } from '../core/pvt/__test-helpers__/fake-firestore';
import { createAgentBondsRouter } from './agent-bonds';

const RESPONDENT = 'wallet_aw_respondent';
const CLAIMANT = 'wallet_aw_claimant';
const OTHER = 'wallet_aw_other';
const ADDRESS = `0x${'a1'.repeat(20)}`;
const FIRST = `0x${'c3'.repeat(32)}`;
const SECOND = `0x${'d4'.repeat(32)}`;

const BOND = {
  bond_id: 'bond_1', agent_wallet_id: RESPONDENT, agent_address: ADDRESS, autonomy_level: 2, amount_pvt: '4242', posted_locked_atomic: '750000000000000000000',
  total_deposited_pvt: '4242', trust_discount_bps: 4242, status: 'active', chain: 'base', post_tx_hash: '0xpost', post_block_number: 1,
  renewal_deadline: 900, last_renewal_at: 5, pending_claims: 2, pe_ids: [], created_at: 10, updated_at: 20,
};
const CLAIM = {
  claim_id: 'claim_first', bond_id: 'bond_1', claimant_wallet_id: CLAIMANT, claimant_address: `0x${'b2'.repeat(20)}`,
  respondent_wallet_id: RESPONDENT, respondent_address: ADDRESS, description: 'PRIVATE words about the work', evidence_pe_ids: ['pe_PRIVATE_1', 'pe_PRIVATE_2'],
  filing_fee_pvt: '15', status: 'filed', chain: 'base', filing_tx_hash: '0xfiled', filing_block_number: 7, onchain_claim_id: FIRST,
  general_dispute_id: 'gd_PRIVATE', pe_ids: [], created_at: 30, updated_at: 40,
};
const OTHERS_CLAIM = { ...CLAIM, claim_id: 'claim_second', onchain_claim_id: SECOND, claimant_wallet_id: OTHER, created_at: 29 };

let db: FakeFirestore;
let used: Set<string>;

function app() {
  const server = express();
  server.use('/v1/bonds', createAgentBondsRouter({
    db,
    cache: {
      isEnabled: () => true, get: async () => null, set: async () => undefined, del: async () => undefined,
      setNx: async (key: string) => { if (used.has(key)) return false; used.add(key); return true; },
    },
  } as unknown as AgentBankDeps));
  return server;
}

/** A wallet token as the app signs one: bound to this method and path, single use. */
function token(user: string, path: string, secret = `secret_of_${user}`): string {
  const payload = Buffer.from(JSON.stringify({
    sub: user, device_id: 'phone', iat: Date.now(), exp: Date.now() + 60_000, jti: randomUUID(), mth: 'GET', pth: path, bh: createHash('sha256').update('').digest('hex'),
  })).toString('base64');
  return `Bearer ${payload}.${createHmac('sha256', secret).update(payload).digest('hex')}`;
}

const read = (path: string, user?: string) => {
  const full = `/v1/bonds/${path}`;
  const call = request(app()).get(full);
  return user ? call.set('Authorization', token(user, full)) : call;
};

const link = (walletId: string, user: string | null) =>
  db.store.set(`agent_wallets/${walletId}`, { id: walletId, agent_id: walletId.replace('wallet_aw_', 'agent.'), status: 'active', linked_human_user_id: user });

beforeEach(() => {
  db = createFakeFirestore();
  used = new Set();
  walletReadPasses.clear();
  link(RESPONDENT, 'usr_owner');
  link(CLAIMANT, 'usr_claimant_owner');
  link(OTHER, 'usr_stranger');
  for (const user of ['usr_owner', 'usr_claimant_owner', 'usr_stranger', 'usr_nobody']) db.store.set(`auth_secrets/${user}`, { secret: `secret_of_${user}` });
  db.store.set('bonds/bond_1', BOND);
  db.store.set('bond_claims/claim_first', CLAIM);
});

describe('GET /v1/bonds/claim/:claimId as a person', () => {
  it('gives the human linked to either party the whole claim, by either id', async () => {
    for (const user of ['usr_owner', 'usr_claimant_owner']) {
      for (const id of [FIRST, 'claim_first']) {
        const res = await read(`claim/${id}`, user).expect(200);
        expect(res.body).toStrictEqual(CLAIM);
        expect(res.headers['cache-control']).toBe('private, no-store');
      }
    }
  });

  it('gives every other person the public answer', async () => {
    const open = (await read(`claim/${FIRST}`).expect(200)).body;
    expect(JSON.stringify(open)).not.toMatch(/PRIVATE|4242/);
    for (const user of ['usr_stranger', 'usr_nobody']) expect((await read(`claim/${FIRST}`, user).expect(200)).body).toStrictEqual(open);
  });

  it('stops at once when the link ends, and follows a new one', async () => {
    link(RESPONDENT, null);
    expect((await read(`claim/${FIRST}`, 'usr_owner').expect(200)).body.description).toBe('');
    link(RESPONDENT, 'usr_nobody');
    expect((await read(`claim/${FIRST}`, 'usr_nobody').expect(200)).body).toStrictEqual(CLAIM);
  });

  it('does not take an agent wallet with no linked human as anyone\'s', async () => {
    link(RESPONDENT, null);
    link(CLAIMANT, null);
    db.store.delete(`agent_wallets/${CLAIMANT}`);
    expect((await read(`claim/${FIRST}`).expect(200)).body.description).toBe('');
    expect((await read(`claim/${FIRST}`, 'usr_nobody').expect(200)).body.description).toBe('');
  });

  it('refuses a token that is forged, replayed, or signed for another request', async () => {
    const path = `/v1/bonds/claim/${FIRST}`;
    const send = (auth: string) => request(app()).get(path).set('Authorization', auth);
    const good = token('usr_owner', path);
    await send(good).expect(200);
    for (const bad of [good, token('usr_owner', path, 'wrong'), token('usr_owner', '/v1/bonds/wallet_aw_respondent')]) {
      expect(JSON.stringify((await send(bad).expect(401)).body)).not.toContain('PRIVATE');
    }
  });

  it('reads any other bearer value as nobody', async () => {
    const res = await request(app()).get(`/v1/bonds/claim/${FIRST}`).set('Authorization', 'Bearer commons-session-token').expect(200);
    expect(res.body.description).toBe('');
  });
});

describe('GET /v1/bonds/:agentId as a person', () => {
  beforeEach(() => { db.store.set('bond_claims/claim_second', OTHERS_CLAIM); });

  it('shows the agent\'s own person every claim against it in full, beside the public bond', async () => {
    const open = (await read(RESPONDENT).expect(200)).body;
    const { body } = await read(RESPONDENT, 'usr_owner').expect(200);
    expect(body.claims).toStrictEqual([CLAIM, OTHERS_CLAIM]);
    expect(body.bond).toStrictEqual(open.bond);
    expect(JSON.stringify(body.bond)).not.toContain('4242');
  });

  it('shows a claimant\'s person their own claim in full and the other as the public sees it', async () => {
    const open = (await read(RESPONDENT).expect(200)).body;
    const { body } = await read(RESPONDENT, 'usr_claimant_owner').expect(200);
    expect(body).toStrictEqual({ ...open, claims: [CLAIM, open.claims[1]] });
  });

  it('shows anyone else the public answer', async () => {
    const open = (await read(RESPONDENT).expect(200)).body;
    expect(JSON.stringify(open)).not.toMatch(/PRIVATE|4242/);
    expect((await read(RESPONDENT, 'usr_nobody').expect(200)).body).toStrictEqual(open);
  });

  it('answers to the agent id the app sends', async () => {
    expect((await read('agent.respondent', 'usr_owner').expect(200)).body.claims).toStrictEqual([CLAIM, OTHERS_CLAIM]);
    expect((await read('agent.respondent').expect(200)).body).toStrictEqual((await read(RESPONDENT).expect(200)).body);
    expect((await read('status/agent.respondent').expect(200)).body).toMatchObject({ has_bond: true, bond_id: 'bond_1' });
    await read('agent.unknown').expect(404);
  });

  it('never takes a wallet or bond id for a name another agent chose', async () => {
    db.store.set('agent_wallets/wallet_aw_impostor', { id: 'wallet_aw_impostor', agent_id: OTHER, status: 'active', linked_human_user_id: null });
    db.store.set('bonds/bond_2', { ...BOND, bond_id: 'bond_2', agent_wallet_id: 'wallet_aw_impostor' });
    expect((await read(`status/${OTHER}`).expect(200)).body.has_bond).toBe(false);
    await read(OTHER).expect(404);
  });

  it('keeps an earlier bond\'s claims in view after the agent posts a new one', async () => {
    db.store.set('bonds/bond_1', { ...BOND, status: 'abandoned' });
    db.store.set('bonds/bond_2', { ...BOND, bond_id: 'bond_2', created_at: 50 });
    db.store.set('bond_claims/claim_new', { ...CLAIM, claim_id: 'claim_new', bond_id: 'bond_2', onchain_claim_id: `0x${'e5'.repeat(32)}`, created_at: 60 });
    const { body } = await read('agent.respondent', 'usr_owner').expect(200);
    expect(body.bond.bond_id).toBe('bond_2');
    expect(body.claims.map((claim: { claim_id: string }) => claim.claim_id)).toStrictEqual(['claim_new', 'claim_first', 'claim_second']);
    expect((await read('agent.respondent', 'usr_nobody').expect(200)).body.claims).toHaveLength(1);
  });

  it('still shows the agent\'s person the claims once the bond has lapsed or ended', async () => {
    db.store.set('bonds/bond_0', { ...BOND, bond_id: 'bond_0', status: 'withdrawn', created_at: 1 });
    for (const status of ['expired', 'abandoned']) {
      db.store.set('bonds/bond_1', { ...BOND, status });
      expect((await read('agent.respondent', 'usr_owner').expect(200)).body.claims).toStrictEqual([CLAIM, OTHERS_CLAIM]);
      await read('agent.respondent', 'usr_nobody').expect(404);
      await read('agent.respondent').expect(404);
    }
  });
});
